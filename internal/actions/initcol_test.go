// Copyright 2023 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package actions

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// TestPersistentCollectionActionsInit covers the actions that initialize and change
// persistent collections.
func TestPersistentCollectionActionsInit(t *testing.T) {
	tests := []struct {
		action  func() plugintypes.Action
		name    string
		data    string
		wantErr string
	}{
		{initcol, "initcol", "ip=%{REMOTE_ADDR}", ""},
		{initcol, "initcol", "GLOBAL=global", ""},
		{initcol, "initcol", "session=x", ""},
		{initcol, "initcol", "foo", "expected syntax"},
		{initcol, "initcol", "foo=bar", "expected IP"},
		{initcol, "initcol", "ip=", "missing"},
		{initcol, "initcol", "tx=x", "expected IP"},
		{initcol, "initcol", "resource=%{REQUEST_FILENAME}", "use GLOBAL"},
		{setsid, "setsid", "%{REQUEST_COOKIES.sid}", ""},
		{setsid, "setsid", "", "missing"},
		{setuid, "setuid", "%{ARGS.user}", ""},
		{setuid, "setuid", "%{nope.user}", "unknown variable"},
		{expirevar, "expirevar", "ip.x=60", ""},
		{expirevar, "expirevar", "ip.x=%{tx.time}", ""},
		{expirevar, "expirevar", "ip.x=99999999999999999999", ""},
		{expirevar, "expirevar", "ip.x=-99999999999999999999", ""},
		{expirevar, "expirevar", "ip.x=99999999999999999999oops", "number of seconds"},
		{expirevar, "expirevar", "ip.x", ""},
		{expirevar, "expirevar", "ip.x=", "expected syntax"},
		{expirevar, "expirevar", "ip.x=abc", "number of seconds"},
		{expirevar, "expirevar", "ip=60", "expected syntax"},
		{expirevar, "expirevar", "tx.x=60", "expected IP"},
		{expirevar, "expirevar", "resource.x=60", "use GLOBAL"},
		{expirevar, "expirevar", "ip.timeout=60", "only setvar:ip.timeout="},
		{setvar, "setvar", "ip.x=+1", ""},
		{setvar, "setvar", "!user.x", ""},
		{setvar, "setvar", "ip.timeout=60", ""},
		{setvar, "setvar", "ip.timeout=%{tx.time}", ""},
		{setvar, "setvar", "ip.timeout=+60", "timeout={seconds}"},
		{setvar, "setvar", "ip.timeout=soon", "number of seconds"},
		{setvar, "setvar", "!ip.timeout", "timeout={seconds}"},
		{setvar, "setvar", "ip.update_counter=0", "setvar:ip.name=+1"},
		{setvar, "setvar", "ip.key=1", "can't be changed"},
		{setvar, "setvar", "ip.__expire_x=1", "can't be changed"},
		{setvar, "setvar", "tx.x=%{ip.is_new}", "&IP:name"},
		{setvar, "setvar", "tx.x=%{resource.y}", "use GLOBAL"},
		{setvar, "setvar", "tx.is_new=1", ""},
		{setvar, "setvar", "resource.x=1", "use GLOBAL"},
	}
	for _, tc := range tests {
		t.Run(tc.name+":"+tc.data, func(t *testing.T) {
			err := tc.action().Init(nil, tc.data)
			if (err != nil) != (tc.wantErr != "") || err != nil && !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("got error %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// ModSecurity's actions that Coraza doesn't have fail with the replacement.
func TestGetUnsupported(t *testing.T) {
	for name, want := range map[string]string{
		"deprecatevar": "use expirevar",
		"setRsc":       "use initcol:global",
		"nope":         "invalid action",
	} {
		if _, err := Get(name); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got error %v, want %q", name, err, want)
		}
	}
}
