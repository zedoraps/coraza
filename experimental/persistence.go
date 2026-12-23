// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package experimental

import (
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/persistence"
)

// wafConfigWithPersistence is the private capability interface
type wafConfigWithPersistence interface {
	WithPersistence(persistence.Store) coraza.WAFConfig
}

// WAFConfigWithPersistence sets where a WAF stores its persistent collections (IP,
// GLOBAL, SESSION, USER). Without it each WAF has its own memory, and a WAF that
// replaces another one starts from nothing. WAFs with the same store share all
// counters and blocks.
func WAFConfigWithPersistence(cfg coraza.WAFConfig, store persistence.Store) coraza.WAFConfig {
	if c, ok := cfg.(wafConfigWithPersistence); ok {
		return c.WithPersistence(store)
	}
	return cfg
}

// WAFWithPersistence is implemented by a WAF that can tell whether its rules need
// a store that outlives it.
type WAFWithPersistence interface {
	// UsesPersistence reports whether a rule changes a persistent collection. It is false
	// for rules that only read one, so it doesn't tell whether a store must be passed: they
	// may depend on what another WAF with the same store writes.
	UsesPersistence() bool
}
