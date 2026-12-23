// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package variables

import (
	"errors"
	"fmt"
	"strings"
)

// ExpirePrefix names the expiry of a variable of a persistent collection:
// IP:__expire_x belongs to IP:x.
const ExpirePrefix = "__expire_"

// ErrNotSupported is wrapped by the errors about parts of ModSecurity's persistent
// collections that Coraza doesn't have.
var ErrNotSupported = errors.New("not supported")

// Persistent reports whether v is a persistent collection.
func (v RuleVariable) Persistent() bool {
	switch v {
	case IP, Global, Session, User:
		return true
	}
	return false
}

// CheckPersistentRead returns an error if key is a built-in variable that ModSecurity
// has in each persistent collection and Coraza doesn't. A rule on it would never match.
func CheckPersistentRead(v RuleVariable, key string) error {
	if !v.Persistent() {
		return nil
	}
	hint := ""
	switch strings.ToLower(key) {
	case "is_new":
		hint = fmt.Sprintf(`set a variable of your own and test it with &%s:name "@eq 0"`, v.Name())
	case "create_time", "last_update_time":
		hint = "store %{TIME_EPOCH} in a variable of your own"
	case "update_counter", "update_rate":
		hint = fmt.Sprintf("count with setvar:%s.name=+1 and expirevar", strings.ToLower(v.Name()))
	case "timeout":
		hint = fmt.Sprintf("only setvar:%s.timeout=<seconds>", strings.ToLower(v.Name()))
	default:
		return nil
	}
	return fmt.Errorf("%s:%s is %w, %s", v.Name(), strings.ToUpper(key), ErrNotSupported, hint)
}

// ParsePersistent returns the persistent collection with the given name.
func ParsePersistent(name string) (RuleVariable, error) {
	v, err := Parse(name)
	if err != nil || !v.Persistent() {
		return Unknown, ParseError(name, fmt.Errorf("invalid persistent collection %q, expected IP, GLOBAL, SESSION or USER", name))
	}
	return v, nil
}

// ParseError returns err, or the replacement if name is ModSecurity's collection RESOURCE,
// which Coraza doesn't have.
func ParseError(name string, err error) error {
	if strings.EqualFold(name, "resource") {
		return fmt.Errorf("collection RESOURCE is %w, use GLOBAL with initcol:global=%%{REQUEST_FILENAME} "+
			"unless other rules bind GLOBAL to another key", ErrNotSupported)
	}
	return err
}

// CheckPersistentWrite returns an error if name can't be set by a rule.
func CheckPersistentWrite(v RuleVariable, name string) error {
	if err := CheckPersistentRead(v, name); err != nil {
		return err
	}
	if lower := strings.ToLower(name); lower == "key" || strings.HasPrefix(lower, ExpirePrefix) {
		return fmt.Errorf("%s:%s can't be changed", v.Name(), name)
	}
	return nil
}
