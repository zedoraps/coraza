// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

// The interruption recorded in the audit log (part H) had no home yet: the
// existing disruptive action and body limit profiles assert the
// interruption returned to the connector, not the audit record.

// Rules that would run in another phase under coraza.rule.multiphase_evaluation
// test a TX variable set in phase 1, as disruptive_actions.yaml does.
var auditLogInterruptionRules = `
SecAuditEngine On
SecAuditLogParts ABFHZ
SecRequestBodyAccess On
SecRequestBodyLimit 16
SecRequestBodyLimitAction Reject
SecRule REQUEST_URI "/deny$" "id:1,phase:1,log,status:403,deny"
SecRule REQUEST_URI "/redirect$" "id:2,phase:1,log,status:307,redirect:https://www.example.com/blocked"
SecRule REQUEST_URI "/drop$" "id:3,phase:1,log,drop"
SecRule REQUEST_URI "/deny5$" "id:4,phase:1,pass,nolog,setvar:tx.deny5=1"
SecRule TX:deny5 "@eq 1" "id:5,phase:5,log,status:500,deny"
`

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "zedoraps",
		Description: "The audit log records the interruption of the transaction",
		Enabled:     true,
		Name:        "audit_log_interruption.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "audit log interruption, engine On",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/pass"},
						Output: profile.ExpectedOutput{
							AuditLogInterruption: &profile.ExpectedAuditLogInterruption{Absent: true},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/deny"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{1},
							AuditLogInterruption: &profile.ExpectedAuditLogInterruption{
								RuleID: 1, Action: "deny", Status: 403, Phase: 1, Enforced: true,
							},
							Interruption: &profile.ExpectedInterruption{RuleID: 1, Action: "deny", Status: 403},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/redirect"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{2},
							AuditLogInterruption: &profile.ExpectedAuditLogInterruption{
								RuleID: 2, Action: "redirect", Status: 307, Data: "https://www.example.com/blocked", Phase: 1, Enforced: true,
							},
							Interruption: &profile.ExpectedInterruption{RuleID: 2, Action: "redirect", Status: 307, Data: "https://www.example.com/blocked"},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/drop"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{3},
							AuditLogInterruption: &profile.ExpectedAuditLogInterruption{
								RuleID: 3, Action: "drop", Status: 403, Phase: 1, Enforced: true,
							},
							Interruption: &profile.ExpectedInterruption{RuleID: 3, Action: "drop", Status: 403},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/deny5"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{5},
							// raised after the response was sent
							AuditLogInterruption: &profile.ExpectedAuditLogInterruption{
								RuleID: 5, Action: "deny", Status: 500, Phase: 5, Enforced: false,
							},
							Interruption: &profile.ExpectedInterruption{RuleID: 5, Action: "deny", Status: 500},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/upload",
							Method:  "POST",
							Headers: map[string]string{"Content-Type": "text/plain"},
							Data:    "a body longer than the limit",
						},
						Output: profile.ExpectedOutput{
							// a body limit is not a rule: rule id 0
							AuditLogInterruption: &profile.ExpectedAuditLogInterruption{
								RuleID: 0, Action: "deny", Status: 413, Phase: 2, Enforced: true,
							},
							Interruption: &profile.ExpectedInterruption{RuleID: 0, Action: "deny", Status: 413},
						},
					},
				},
			},
		},
	},
	Rules: "SecRuleEngine On\n" + auditLogInterruptionRules,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "zedoraps",
		Description: "In DetectionOnly the audit log records the would-be interruption as not enforced",
		Enabled:     true,
		Name:        "audit_log_interruption_detection_only.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "audit log interruption, engine DetectionOnly",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/pass"},
						Output: profile.ExpectedOutput{
							AuditLogInterruption: &profile.ExpectedAuditLogInterruption{Absent: true},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/deny"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{1},
							AuditLogInterruption: &profile.ExpectedAuditLogInterruption{
								RuleID: 1, Action: "deny", Status: 403, Phase: 1, Enforced: false,
							},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/redirect"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{2},
							AuditLogInterruption: &profile.ExpectedAuditLogInterruption{
								RuleID: 2, Action: "redirect", Status: 307, Data: "https://www.example.com/blocked", Phase: 1, Enforced: false,
							},
						},
					},
				},
			},
		},
	},
	Rules: "SecRuleEngine DetectionOnly\n" + auditLogInterruptionRules,
})
