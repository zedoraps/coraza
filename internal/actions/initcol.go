// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package actions

import (
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/macro"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	internalvariables "github.com/corazawaf/coraza/v3/internal/variables"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// Action Group: Non-disruptive
//
// Description:
// Initializes a persistent collection: IP, GLOBAL, SESSION or USER. From then on its variables are those
// stored under the given key, which other transactions read and change at the same time.
// Until then the collection is empty, and changes to it are dropped.
// The first key of a transaction stays; a second `initcol` for the same collection has no effect.
//
// An IPv6 client can use any address of its /64, so use the transformation `ipv6Net64` for the
// key of a client address.
//
// Example:
// ```seclang
// # Initializes IP address tracking, which is best done in phase 1
// SecRule REMOTE_ADDR "@unconditionalMatch" "phase:1,id:116,nolog,pass,t:none,t:ipv6Net64,initcol:ip=%{MATCHED_VAR}"
// ```
type initcolFn struct {
	collection variables.RuleVariable
	key        macro.Macro
}

func (a *initcolFn) Init(_ plugintypes.RuleMetadata, data string) error {
	col, key, ok := strings.Cut(data, "=")
	if !ok {
		return ErrInvalidKVArguments
	}
	v, err := internalvariables.ParsePersistent(col)
	if err != nil {
		return err
	}
	a.collection = v
	return a.initKey(key)
}

func (a *initcolFn) initKey(key string) error {
	if key == "" {
		return ErrMissingArguments
	}
	var err error
	a.key, err = macro.NewMacro(key)
	return err
}

func (a *initcolFn) Evaluate(r plugintypes.RuleMetadata, tx plugintypes.TransactionState) {
	key := a.key.Expand(tx)
	if key == "" {
		tx.DebugLogger().Debug().Int("rule_id", r.ID()).Msg("Persistent collection not initialized, its key is empty")
		return
	}
	tx.(*corazawaf.Transaction).InitCollection(a.collection, key)
}

// PhaseBound is explained at setvarFn.
func (a *initcolFn) PhaseBound() bool {
	return true
}

func (a *initcolFn) Type() plugintypes.ActionType {
	return plugintypes.ActionTypeNondisruptive
}

func initcol() plugintypes.Action {
	return &initcolFn{}
}

var (
	_ plugintypes.Action = &initcolFn{}
	_ ruleActionWrapper  = initcol
)
