// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Persistent collections within one transaction; state between transactions is in testing/persistent_collections_test.go",
		Enabled:     true,
		Name:        "persistent_collections.yaml",
	},
	Tests: []profile.Test{{
		Title: "persistent collections",
		Stages: []profile.Stage{{
			Stage: profile.SubStage{
				Input: profile.StageInput{
					Method:  "GET",
					URI:     "/?sid=abc&user=Alice&name=key&expire=__expire_count",
					Headers: map[string]string{"Cookie": "sid=abc"},
				},
				Output: profile.ExpectedOutput{
					TriggeredRules: []int{
						10, 11, 12, 13, 14, 15, 20, 21, 22, 23, 24, 25, 26, 30, 31, 32, 33, 34, 40, 41, 42, 43, 50, 51, 60, 61, 62, 70, 71, 72,
					},
					NonTriggeredRules: []int{102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114},
					LogContains:       "logged client1: 7 of client1",
				},
			},
		}},
	}},
	Rules: `
# Without a key a collection is empty and changes are dropped.
SecAction "id:1,phase:1,pass,nolog,setvar:ip.early=1,expirevar:ip.early=60"
SecRule &IP "@eq 0" "id:10,phase:1,pass,log"
SecRule &IP:early "@eq 0" "id:11,phase:1,pass,log"
SecRule &IP:KEY "@eq 0" "id:12,phase:1,pass,log"
SecRule &SESSIONID|&USERID "@eq 0" "id:13,phase:1,pass,log"
SecRule SESSIONID|USERID "@rx ^$" "id:107,phase:1,pass,log"

# The first key stays. An empty one is ignored.
SecAction "id:2,phase:1,pass,nolog,initcol:ip=%{TX.nothing},initcol:IP=client1,initcol:ip=client2"
SecRule IP:KEY "@streq client1" "id:14,phase:1,pass,log"
SecRule REQUEST_COOKIES:sid "@unconditionalMatch" "id:3,phase:1,pass,nolog,setsid:%{MATCHED_VAR}"
SecRule ARGS_GET:user "@unconditionalMatch" "id:4,phase:1,pass,nolog,t:lowercase,setuid:%{MATCHED_VAR}"
SecRule SESSIONID "@streq abc" "id:15,phase:1,pass,log"

# Values and arithmetic. Names ignore case.
SecAction "id:5,phase:1,pass,nolog,setvar:ip.Count=5,setvar:ip.count=+%{ip.count},setvar:ip.COUNT=-3,setvar:ip.flag,setvar:ip.below=+1,setvar:ip.below=-5,setvar:ip.none=-1"
SecRule IP:count "@eq 7" "id:20,phase:1,pass,log,msg:'logged %{ip.key}: %{ip.count} of %{IP.KEY}'"
SecRule IP:flag "@streq 1" "id:21,phase:1,pass,log"
SecRule IP:below "@eq 0" "id:22,phase:1,pass,log"
SecRule &IP:none "@eq 0" "id:23,phase:1,pass,log"
SecRule &IP "@eq 3" "id:24,phase:1,pass,log"
SecRule &IP:/^(count|flag)$/ "@eq 2" "id:25,phase:1,pass,log"
SecRule IP|!IP:count|!IP:flag "@streq 0" "id:26,phase:1,pass,log"
SecRule IP|!IP:count "@eq 7" "id:102,phase:1,pass,log"
SecRule GLOBAL:count|SESSION:count|USER:count "@eq 7" "id:103,phase:1,pass,log"

# The expiry of a variable
SecRule &IP:__expire_count "@eq 0" "id:30,phase:1,pass,log"
SecAction "id:6,phase:1,pass,nolog,expirevar:ip.count=60"
SecRule &IP:__expire_count "@eq 1" "id:31,phase:1,pass,log"
SecRule IP:__expire_count "@gt %{TIME_EPOCH}" "id:32,phase:1,pass,log"
SecRule &IP "@eq 3" "id:33,phase:1,pass,log"
SecAction "id:7,phase:1,pass,nolog,setvar:!ip.count"
SecRule &IP:__expire_count "@eq 0" "id:34,phase:1,pass,log"
SecRule &IP:count "@gt 0" "id:104,phase:1,pass,log"

# The other collections
SecAction "id:8,phase:1,pass,nolog,initcol:global=all,setvar:global.x=g,setvar:session.x=s,setvar:user.x=%{userid}"
SecRule GLOBAL:x "@streq g" "id:40,phase:1,pass,log"
SecRule SESSION:x "@streq s" "id:41,phase:1,pass,log"
SecRule USER:x "@streq alice" "id:42,phase:1,pass,log"
SecRule &IP:x "@eq 0" "id:43,phase:1,pass,log"

# A transformed value isn't reused after the variable changed.
SecAction "id:9,phase:1,pass,nolog,setvar:ip.text=AAAA"
SecRule IP:text "@streq aaaa" "id:50,phase:1,pass,log,t:lowercase,setvar:ip.text=BBBB"
SecRule IP:text "@streq aaaa" "id:105,phase:1,pass,log,t:lowercase"
SecRule IP:text "@streq bbbb" "id:51,phase:1,pass,log,t:lowercase"

# A time that is no number ends the variable instead of keeping it forever.
SecAction "id:16,phase:1,pass,nolog,setvar:ip.block=1,expirevar:ip.block=%{TX.nothing}"
SecRule IP:block "@eq 1" "id:106,phase:1,pass,log"

# A number that is too large is a long time.
SecAction "id:17,phase:1,pass,nolog,setvar:tx.long=99999999999999999999,setvar:ip.long=1,expirevar:ip.long=%{TX.long}"
SecRule IP:long "@eq 1" "id:60,phase:1,pass,log"
# Text that only begins with such a number is none: no time, and 0 to add.
SecAction "id:28,phase:1,pass,nolog,setvar:tx.text=99999999999999999999oops,setvar:ip.text2=1,expirevar:ip.text2=%{TX.text},setvar:ip.sum=1,setvar:ip.sum=+%{TX.text}"
SecRule IP:text2 "@eq 1" "id:111,phase:1,pass,log"
SecRule IP:sum "@eq 1" "id:62,phase:1,pass,log"

# A name from a macro can't be one that the collection keeps for itself.
SecAction "id:18,phase:1,pass,nolog,setvar:ip.%{ARGS.name}=evil,setvar:ip.%{ARGS.expire}=evil,setvar:!ip.%{ARGS.name}"
SecAction "id:19,phase:1,pass,nolog,setvar:ip.%{ARGS.name}=+1,expirevar:ip.%{ARGS.name}=60"
SecRule IP "@streq evil" "id:108,phase:1,pass,log"
SecRule IP:KEY "!@streq client1" "id:109,phase:1,pass,log"
SecRule &IP:/^(key|__expire_count)$/ "@gt 0" "id:110,phase:1,pass,log"

# Any other name can.
SecAction "id:27,phase:1,pass,nolog,setvar:ip.%{ARGS.user}=1"
SecRule IP:alice "@eq 1" "id:61,phase:1,pass,log"

# A change happens in the phase of its rule, also if multiphase evaluation could match earlier.
SecAction "id:29,phase:2,pass,nolog,setvar:ip.order=5,setvar:ip.chain=5,setvar:ip.expiry=5"
SecRule REQUEST_METHOD "@streq GET" "id:35,phase:2,pass,nolog,setvar:ip.order=+1"
SecRule REQUEST_METHOD "@streq GET" "id:36,phase:2,pass,nolog,chain"
    SecRule REQUEST_METHOD "@streq GET" "t:none,setvar:ip.chain=+1"
SecRule REQUEST_METHOD "@streq GET" "id:37,phase:2,pass,nolog,expirevar:ip.expiry=0"
SecRule IP:order "@eq 6" "id:70,phase:2,pass,log"
SecRule IP:chain "@eq 6" "id:71,phase:2,pass,log"
SecRule &IP:expiry "@eq 0" "id:72,phase:2,pass,log"
# So does a read, in every link of a chain.
SecRule &IP:order "@eq 0" "id:112,phase:2,pass,log,chain"
    SecRule REQUEST_METHOD "@streq GET" "t:none"
SecRule REQUEST_METHOD "@streq GET" "id:113,phase:2,pass,log,setvar:tx.a=1,chain"
    SecRule &IP:order "@eq 0" "t:none"
SecRule REQUEST_METHOD "@streq GET" "id:114,phase:2,pass,log,chain"
    SecRule &IP:order|&REQUEST_METHOD "@eq 0" "t:none"
`,
})
