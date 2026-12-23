// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package actions

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/corazawaf/coraza/v3/experimental/plugins/macro"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	utils "github.com/corazawaf/coraza/v3/internal/strings"
	internalvariables "github.com/corazawaf/coraza/v3/internal/variables"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// newSecondsMacro reads a time in seconds, which may be a macro.
func newSecondsMacro(data string) (macro.Macro, error) {
	if !strings.Contains(data, "%{") {
		if _, err := parseSeconds(data); err != nil {
			return nil, err
		}
	}
	return macro.NewMacro(data)
}

// parseInteger is strconv.Atoi, except that a number out of range is the nearest one in it.
func parseInteger(value string) (int, error) {
	n, err := strconv.Atoi(value)
	// strconv stops where the number gets too large, whatever follows.
	if errors.Is(err, strconv.ErrRange) && strings.Trim(value[1:], "0123456789") == "" {
		err = nil
	}
	return n, err
}

// parseSeconds reads a number of seconds, up to what a time.Duration holds.
func parseSeconds(value string) (time.Duration, error) {
	seconds, err := parseInteger(value)
	if err != nil {
		return 0, fmt.Errorf("%w %q", corazawaf.ErrInvalidSeconds, value)
	}
	return time.Duration(min(max(int64(seconds), 0), math.MaxInt64/int64(time.Second))) * time.Second, nil
}

// expandPersistentName returns the name of a variable, which rules must be able to set:
// a macro may bring any name.
func expandPersistentName(v variables.RuleVariable, m macro.Macro, tx plugintypes.TransactionState) (string, error) {
	name := m.Expand(tx)
	if !strings.Contains(m.String(), "%{") {
		return name, nil
	}
	return name, internalvariables.CheckPersistentWrite(v, name)
}

func persistentResult(r plugintypes.RuleMetadata, tx plugintypes.TransactionState, v variables.RuleVariable, err error) {
	if err != nil {
		tx.(*corazawaf.Transaction).PersistenceFailed(r.ID(), v, err)
	}
}

// literalName returns the name of a variable, or "" if it depends on a macro.
func literalName(name macro.Macro) string {
	if name == nil {
		return "timeout"
	}
	if strings.Contains(name.String(), "%{") {
		return ""
	}
	return utils.ToLower(name.String())
}
