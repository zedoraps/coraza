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
// Initializes the persistent collection SESSION for a session, like `initcol:session`.
// The variable SESSIONID holds the key. Hash a session id, as in the example, so that a rule that logs
// the key doesn't log a cookie that is still valid.
//
// Example:
// ```seclang
// SecRule REQUEST_COOKIES:PHPSESSID "!@rx ^$" "id:138,phase:1,nolog,pass,chain"
//
//	SecRule REQUEST_COOKIES:PHPSESSID "@unconditionalMatch" "t:none,t:sha1,t:hexEncode,setsid:%{MATCHED_VAR}"
//
// ```
type setsidFn struct {
	initcolFn
}

func (a *setsidFn) Init(_ plugintypes.RuleMetadata, data string) error {
	a.collection = variables.Session
	return a.initKey(data)
}

func setsid() plugintypes.Action {
	return &setsidFn{}
}

var (
	_ plugintypes.Action = &setsidFn{}
	_ ruleActionWrapper  = setsid
)
