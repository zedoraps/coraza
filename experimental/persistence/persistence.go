// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// Package persistence stores the variables of persistent collections (IP, GLOBAL,
// SESSION, USER), which outlive a transaction.
//
// See ADR-0085 for the design.
package persistence

import (
	"errors"
	"time"
)

// ErrLimit is returned when a change would exceed a limit of the store. The
// stored state is unchanged.
var ErrLimit = errors.New("persistent collection limit exceeded")

// ID names one record: the variables of one client, session, user or purpose.
type ID struct {
	// Collection is the upper-case name of the collection, e.g. "IP".
	Collection string
	// Key is what the collection was initialized with. Clients may choose it.
	Key string
}

// Variable is one value of a record.
type Variable struct {
	Name  string
	Value string
	// TTL is the time left until the variable expires, 0 if it doesn't.
	TTL time.Duration
}

// Store keeps records. All methods are called concurrently, and each is atomic:
// rules rely on Add for exact counts, and see a change as soon as it returns.
// The methods run while a request waits.
//
// Names are lower-case. The idle argument is how long the record is kept after
// this change, unless Expire set the record's own time. A record with a variable
// that expires later is kept until then.
//
// A Store must bound its memory: clients choose the keys. It must not retain the
// strings it is given, which may point into a request.
type Store interface {
	// Get returns a variable. It returns the TTL even if ok is false: a variable
	// may be given an expiry before a value.
	Get(id ID, name string) (v Variable, ok bool)
	// All returns the variables of a record that have a value.
	All(id ID) []Variable
	// Set assigns a value. A running expiry goes on.
	Set(id ID, name, value string, idle time.Duration) error
	// Add adds delta to an integer. The result stays between 0 and the largest int.
	// A value that is no integer counts as 0. A negative delta doesn't create a
	// variable.
	Add(id ID, name string, delta int, idle time.Duration) error
	// Expire removes the variable after ttl, counted from now, or immediately if
	// ttl isn't positive. An empty name sets the idle time of the record itself; 0
	// goes back to the one that each change brings.
	Expire(id ID, name string, ttl, idle time.Duration) error
	// Delete removes a variable and its expiry. It doesn't restart the idle time of
	// the record.
	Delete(id ID, name string) error
}
