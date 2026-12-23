// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package collections

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/persistence"
	"github.com/corazawaf/coraza/v3/internal/corazarules"
	utils "github.com/corazawaf/coraza/v3/internal/strings"
	internalvariables "github.com/corazawaf/coraza/v3/internal/variables"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// ErrNotInitialized is returned for a change to a persistent collection without a key.
var ErrNotInitialized = errors.New("persistent collection is not initialized")

// Persistent is a persistent collection of a transaction. It holds no variables,
// only the key they are stored under: each read asks the store and each change is
// one atomic operation on it. Without a key it is empty.
type Persistent struct {
	variable variables.RuleVariable
	store    persistence.Store
	key      string
	// idle is how long a record is kept after a change.
	idle time.Duration
}

var _ collection.Keyed = &Persistent{}

// NewPersistent creates a persistent collection without a key.
func NewPersistent(variable variables.RuleVariable) Persistent {
	return Persistent{variable: variable}
}

// Init binds the collection to a key. The first key of a transaction stays, as in
// ModSecurity v2. It reports false if there already is a different one.
func (c *Persistent) Init(store persistence.Store, key string, idle time.Duration) bool {
	if c.key != "" || key == "" {
		return c.key == key || key == ""
	}
	c.store, c.key, c.idle = store, key, idle
	return true
}

// Key returns the key, or "" if there is none.
func (c *Persistent) Key() string {
	return c.key
}

func (c *Persistent) id() persistence.ID {
	return persistence.ID{Collection: c.variable.Name(), Key: c.key}
}

// SetVar assigns a value to a variable.
func (c *Persistent) SetVar(name, value string) error {
	if c.key == "" {
		return ErrNotInitialized
	}
	return c.store.Set(c.id(), utils.ToLower(name), value, c.idle)
}

// AddVar adds delta to a variable.
func (c *Persistent) AddVar(name string, delta int) error {
	if c.key == "" {
		return ErrNotInitialized
	}
	return c.store.Add(c.id(), utils.ToLower(name), delta, c.idle)
}

// ExpireVar removes a variable after ttl, or sets how long the record is kept if
// name is empty.
func (c *Persistent) ExpireVar(name string, ttl time.Duration) error {
	if c.key == "" {
		return ErrNotInitialized
	}
	return c.store.Expire(c.id(), utils.ToLower(name), ttl, c.idle)
}

// RemoveVar removes a variable.
func (c *Persistent) RemoveVar(name string) error {
	if c.key == "" {
		return ErrNotInitialized
	}
	return c.store.Delete(c.id(), utils.ToLower(name))
}

// GetFirst returns the value of a variable.
func (c *Persistent) GetFirst(name string) (string, bool) {
	if c.key == "" {
		return "", false
	}
	name = utils.ToLower(name)
	if name == "key" {
		return c.key, true
	}
	if name, ok := strings.CutPrefix(name, internalvariables.ExpirePrefix); ok {
		v, _ := c.store.Get(c.id(), name)
		if v.TTL <= 0 {
			return "", false
		}
		return strconv.FormatInt(time.Now().Add(v.TTL).Unix(), 10), true
	}
	v, ok := c.store.Get(c.id(), name)
	return v.Value, ok
}

// Get implements collection.Keyed.
func (c *Persistent) Get(name string) []string {
	if v, ok := c.GetFirst(name); ok {
		return []string{v}
	}
	return nil
}

// FindString implements collection.Keyed.
func (c *Persistent) FindString(name string) []types.MatchData {
	if v, ok := c.GetFirst(name); ok {
		return []types.MatchData{c.match(utils.ToLower(name), v)}
	}
	return nil
}

// FindRegex implements collection.Keyed.
func (c *Persistent) FindRegex(key *regexp.Regexp) []types.MatchData {
	return c.find(func(name string) bool { return utils.MatchKeyRegex(key, name) })
}

// FindAll implements collection.Collection. KEY and the expiries are only found by
// their name, so that a rule on IP or &IP sees what rules have stored.
func (c *Persistent) FindAll() []types.MatchData {
	return c.find(func(string) bool { return true })
}

func (c *Persistent) find(selected func(name string) bool) []types.MatchData {
	if c.key == "" {
		return nil
	}
	var res []types.MatchData
	for _, v := range c.store.All(c.id()) {
		if selected(v.Name) {
			res = append(res, c.match(v.Name, v.Value))
		}
	}
	return res
}

func (c *Persistent) match(name, value string) types.MatchData {
	return &corazarules.MatchData{Variable_: c.variable, Key_: name, Value_: value}
}

// Name implements collection.Collection.
func (c *Persistent) Name() string {
	return c.variable.Name()
}

// Reset removes the key. The stored variables stay.
func (c *Persistent) Reset() {
	c.store, c.key, c.idle = nil, "", 0
}

// Format tells whether there is a key. It doesn't write the key, which often is the
// session cookie, nor the stored variables.
func (c *Persistent) Format(res *strings.Builder) {
	formatKey(res, c.variable, c.key)
}

func formatKey(res *strings.Builder, v variables.RuleVariable, key string) {
	res.WriteString(v.Name())
	if key == "" {
		res.WriteString(": not initialized\n")
	} else {
		res.WriteString(": initialized\n")
	}
}

// PersistentKey is a view of the key of a persistent collection, as SESSIONID and
// USERID are.
type PersistentKey struct {
	Variable variables.RuleVariable
	Of       *Persistent
}

var _ collection.Single = &PersistentKey{}

// Get implements collection.Single.
func (c *PersistentKey) Get() string {
	return c.Of.key
}

// FindAll implements collection.Collection.
func (c *PersistentKey) FindAll() []types.MatchData {
	if c.Of.key == "" {
		return nil
	}
	return []types.MatchData{&corazarules.MatchData{Variable_: c.Variable, Value_: c.Of.key}}
}

// Format tells whether there is a key, see Persistent.Format.
func (c *PersistentKey) Format(res *strings.Builder) {
	formatKey(res, c.Variable, c.Of.key)
}

// Name implements collection.Collection.
func (c *PersistentKey) Name() string {
	return c.Variable.Name()
}
