// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"errors"
	"sync/atomic"
	"time"

	"github.com/corazawaf/coraza/v3/experimental/persistence"
	"github.com/corazawaf/coraza/v3/internal/collections"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// defaultCollectionTimeout is the default of SecCollectionTimeout, as in ModSecurity.
const defaultCollectionTimeout = time.Hour

// persistenceReportInterval is the least time between two warnings about a store.
const persistenceReportInterval = time.Minute

// ErrInvalidSeconds is wrapped by the error of an action whose time is no number.
var ErrInvalidSeconds = errors.New("invalid number of seconds")

// processStart is the zero of the monotonic clock for persistenceReport.
var processStart = time.Now()

// persistenceReport counts what rules don't get told: the failure policy is that a
// rule goes on as if the variable hadn't changed.
type persistenceReport struct {
	// next is when a warning may be logged again, and poll when to ask the store
	// for evictions, both since processStart.
	next           atomic.Int64
	poll           atomic.Int64
	failed         atomic.Uint64
	invalidSeconds atomic.Uint64
	rebound        atomic.Uint64
	// busy is true while one request reports. It guards evicted, the count of the
	// store at the last report.
	busy    atomic.Bool
	evicted uint64
}

// memoryStats is implemented by a store that can tell that it is full.
type memoryStats interface {
	Stats() persistence.MemoryStats
}

// persistentCollections holds the persistent collections of a transaction.
type persistentCollections struct {
	ip, global, session, user collections.Persistent
	sessionid, userid         collections.PersistentKey
}

func newPersistentCollections() *persistentCollections {
	c := &persistentCollections{
		ip:      collections.NewPersistent(variables.IP),
		global:  collections.NewPersistent(variables.Global),
		session: collections.NewPersistent(variables.Session),
		user:    collections.NewPersistent(variables.User),
	}
	c.sessionid = collections.PersistentKey{Variable: variables.Sessionid, Of: &c.session}
	c.userid = collections.PersistentKey{Variable: variables.Userid, Of: &c.user}
	return c
}

// persistentCollection returns the collection of v, or nil if v isn't persistent.
func (tx *Transaction) persistentCollection(v variables.RuleVariable) *collections.Persistent {
	switch v {
	case variables.IP:
		return &tx.variables.persistent.ip
	case variables.Global:
		return &tx.variables.persistent.global
	case variables.Session:
		return &tx.variables.persistent.session
	case variables.User:
		return &tx.variables.persistent.user
	}
	return nil
}

// InitCollection binds the persistent collection v to key for this transaction.
func (tx *Transaction) InitCollection(v variables.RuleVariable, key string) {
	col := tx.persistentCollection(v)
	if col == nil {
		return
	}
	if !col.Init(tx.WAF.Persistence, key, tx.WAF.CollectionTimeout) {
		tx.debugLogger.Debug().Str("collection", v.Name()).Msg("Collection is already initialized with another key")
		tx.WAF.persistenceReport.rebound.Add(1)
	}
	tx.WAF.reportPersistence(time.Since(processStart))
}

// PersistenceFailed records that a change to a persistent collection was dropped, or
// that its time was no number.
func (tx *Transaction) PersistenceFailed(ruleID int, v variables.RuleVariable, err error) {
	tx.debugLogger.Debug().Int("rule_id", ruleID).Str("collection", v.Name()).Err(err).Msg("Persistent collection not changed")
	if errors.Is(err, ErrInvalidSeconds) {
		tx.WAF.persistenceReport.invalidSeconds.Add(1)
	} else {
		tx.WAF.persistenceReport.failed.Add(1)
	}
	tx.WAF.reportPersistence(time.Since(processStart))
}

// reportPersistence logs what went wrong since the last report, at most once in
// persistenceReportInterval however many requests an attacker sends. now is the time
// since processStart, not the start of the request, which may be long ago.
func (w *WAF) reportPersistence(now time.Duration) {
	r := &w.persistenceReport
	due := func() bool {
		return int64(now) >= r.next.Load() &&
			(int64(now) >= r.poll.Load() || r.failed.Load()+r.invalidSeconds.Load()+r.rebound.Load() != 0)
	}
	if !due() || !r.busy.CompareAndSwap(false, true) {
		return
	}
	defer r.busy.Store(false)
	// Another request may have reported in between.
	if !due() {
		return
	}
	later := int64(now + persistenceReportInterval)
	r.poll.Store(later)
	failed, invalid, rebound := r.failed.Swap(0), r.invalidSeconds.Swap(0), r.rebound.Swap(0)
	var st persistence.MemoryStats
	if s, ok := w.Persistence.(memoryStats); ok {
		st = s.Stats()
	}
	evicted := st.Evicted - r.evicted
	r.evicted = st.Evicted
	if failed+invalid+rebound+evicted == 0 {
		return
	}
	r.next.Store(later)
	w.Logger.Warn().
		Uint("changes_dropped", uint(failed)).
		Uint("invalid_seconds", uint(invalid)).
		Uint("second_initcol_ignored", uint(rebound)).
		Uint("records_evicted", uint(evicted)).
		Int("records", st.Records).
		Int("bytes", st.Bytes).
		Msg("Persistent collections lose state: see the debug log for the rules")
}

// PersistentChange is what an action does to a variable of a persistent collection.
type PersistentChange uint8

const (
	// PersistentAssign gives the variable a value.
	PersistentAssign PersistentChange = iota
	// PersistentExpire sets when it expires.
	PersistentExpire
	// PersistentRemove removes it.
	PersistentRemove
)

// persistentWriter is implemented by actions that change persistent collections.
type persistentWriter interface {
	// PersistentVariable returns the collection and the name of the variable, or ""
	// for a name with a macro, and what the action does.
	PersistentVariable() (v variables.RuleVariable, name string, change PersistentChange)
}

// UsesPersistence reports whether a rule changes a persistent collection. Rules that
// only initialize one, as CRS does, don't need the state to outlive the WAF.
func (w *WAF) UsesPersistence() bool {
	found := false
	w.persistentWrites(func(_ *Rule, _ variables.RuleVariable, _ string, _ PersistentChange) { found = true })
	return found
}

// CheckPersistence warns about an expirevar on a variable that no rule sets: the
// variable the author meant then never expires. It is called once, when the rules are
// loaded: evictions before that were reported by the WAF that used the store then.
func (w *WAF) CheckPersistence() {
	if s, ok := w.Persistence.(memoryStats); ok {
		w.persistenceReport.evicted = s.Stats().Evicted
	}
	type variable struct {
		v    variables.RuleVariable
		name string
	}
	assigned := map[variable]bool{}
	w.persistentWrites(func(_ *Rule, v variables.RuleVariable, name string, change PersistentChange) {
		if change == PersistentAssign {
			assigned[variable{v, name}] = true
		}
	})
	w.persistentWrites(func(r *Rule, v variables.RuleVariable, name string, change PersistentChange) {
		// A name with a macro may be any name.
		if change != PersistentExpire || name == "" || assigned[variable{v, name}] || assigned[variable{v, ""}] {
			return
		}
		id := r.ID_
		if id == noID {
			id = r.ParentID_
		}
		w.Logger.Warn().Int("rule_id", id).Str("variable", v.Name()+":"+name).
			Msg("expirevar names a variable that no rule sets")
	})
}

func (w *WAF) persistentWrites(f func(r *Rule, v variables.RuleVariable, name string, change PersistentChange)) {
	rules := w.Rules.GetRules()
	for i := range rules {
		for r := &rules[i]; r != nil; r = r.Chain {
			for _, a := range r.actions {
				if pw, ok := a.Function.(persistentWriter); ok {
					if v, name, change := pw.PersistentVariable(); v.Persistent() {
						f(r, v, name, change)
					}
				}
			}
		}
	}
}
