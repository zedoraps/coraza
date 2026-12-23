// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package actions

import (
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// Action Group: Non-disruptive
//
// Description:
// Initializes the persistent collection USER for a user account, like `initcol:user`.
// The variable USERID holds the key.
//
// Example:
// ```seclang
// SecRule ARGS_POST:username "!@rx ^$" "id:139,phase:2,nolog,pass,t:none,t:lowercase,setuid:%{MATCHED_VAR}"
// ```
type setuidFn struct {
	initcolFn
}

func (a *setuidFn) Init(_ plugintypes.RuleMetadata, data string) error {
	a.collection = variables.User
	return a.initKey(data)
}

func setuid() plugintypes.Action {
	return &setuidFn{}
}

var (
	_ plugintypes.Action = &setuidFn{}
	_ ruleActionWrapper  = setuid
)
