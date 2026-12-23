// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package actions

import (
	"errors"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/macro"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/collections"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	internalvariables "github.com/corazawaf/coraza/v3/internal/variables"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// Action Group: Non-disruptive
//
// Description:
// Removes a variable of a persistent collection (IP, GLOBAL, SESSION, USER) after the given time in seconds.
//
// Each `expirevar` starts the time again. A rule that counts and calls it on each request therefore
// keeps the counter until a client pauses. For a window of fixed length, start the time only if none is
// running, as in the example. `setvar` doesn't change a running time; removing the variable ends it.
//
// Example:
// ```seclang
// # Count the requests of a client within 60 seconds
// SecAction "phase:1,id:114,nolog,pass,setvar:ip.requests=+1"
// SecRule &IP:__expire_requests "@eq 0" "phase:1,id:115,nolog,pass,expirevar:ip.requests=60"
// ```
type expirevarFn struct {
	collection variables.RuleVariable
	name       macro.Macro
	seconds    macro.Macro
}

func (a *expirevarFn) Init(_ plugintypes.RuleMetadata, data string) error {
	key, seconds, ok := strings.Cut(data, "=")
	if !ok {
		// As in ModSecurity
		seconds = "1"
	}
	col, name, _ := strings.Cut(key, ".")
	v, err := internalvariables.ParsePersistent(col)
	if err != nil {
		return err
	}
	if strings.TrimSpace(name) == "" || seconds == "" {
		return errors.New("invalid arguments, expected syntax {collection}.{key}={seconds}")
	}
	if err := internalvariables.CheckPersistentWrite(v, name); err != nil {
		return err
	}
	a.collection = v
	if a.name, err = macro.NewMacro(name); err != nil {
		return err
	}
	a.seconds, err = newSecondsMacro(seconds)
	return err
}

func (a *expirevarFn) Evaluate(r plugintypes.RuleMetadata, tx plugintypes.TransactionState) {
	col, ok := tx.Collection(a.collection).(*collections.Persistent)
	if !ok {
		return
	}
	name, err := expandPersistentName(a.collection, a.name, tx)
	if name == "" {
		tx.DebugLogger().Debug().Int("rule_id", r.ID()).Str("var_key", a.name.String()).Msg("expirevar key expanded to the empty string, skipping")
		return
	}
	if err != nil {
		persistentResult(r, tx, a.collection, err)
		return
	}
	// Text that is no number, as an unset macro, counts as 0 as in ModSecurity: a block
	// without its time ends at once instead of lasting forever.
	ttl, parseErr := parseSeconds(a.seconds.Expand(tx))
	persistentResult(r, tx, a.collection, parseErr)
	persistentResult(r, tx, a.collection, col.ExpireVar(name, ttl))
}

// PersistentVariable tells the WAF which variable the action changes.
func (a *expirevarFn) PersistentVariable() (variables.RuleVariable, string, corazawaf.PersistentChange) {
	return a.collection, literalName(a.name), corazawaf.PersistentExpire
}

// PhaseBound is explained at setvarFn.
func (a *expirevarFn) PhaseBound() bool {
	return true
}

func (a *expirevarFn) Type() plugintypes.ActionType {
	return plugintypes.ActionTypeNondisruptive
}

func expirevar() plugintypes.Action {
	return &expirevarFn{}
}

var (
	_ plugintypes.Action = &expirevarFn{}
	_ ruleActionWrapper  = expirevar
)
