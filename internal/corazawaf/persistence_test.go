// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental/persistence"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// evictingStore evicts one record at each look.
type evictingStore struct {
	persistence.Store
	mu sync.Mutex
	n  uint64
}

func (s *evictingStore) Stats() persistence.MemoryStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	return persistence.MemoryStats{Evicted: s.n}
}

// TestReportPersistence checks that requests that report at the same time log one
// warning for each interval, with a count that makes sense.
func TestReportPersistence(t *testing.T) {
	var log bytes.Buffer
	waf := NewWAF()
	waf.Logger = debuglog.Default().WithLevel(debuglog.LevelWarn).WithOutput(&log)
	waf.Persistence = &evictingStore{Store: waf.Persistence}
	const intervals = 200
	for i := range intervals {
		var wg sync.WaitGroup
		for range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				waf.persistenceReport.failed.Add(1)
				waf.reportPersistence(time.Duration(i+1) * persistenceReportInterval)
			}()
		}
		wg.Wait()
	}
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != intervals {
		t.Errorf("%d warnings in %d intervals", len(lines), intervals)
	}
	for _, l := range lines {
		_, rest, _ := strings.Cut(l, "records_evicted=")
		n, err := strconv.Atoi(strings.Fields(rest + " ?")[0])
		if err != nil || n != 1 {
			t.Fatalf("unexpected number of evictions: %s", l)
		}
	}
}

// TestReportPersistenceTime checks that a request that began before the last report
// doesn't hold back the next one, and what is counted as what.
func TestReportPersistenceTime(t *testing.T) {
	var log bytes.Buffer
	waf := NewWAF()
	waf.Logger = debuglog.Default().WithLevel(debuglog.LevelWarn).WithOutput(&log)
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.Timestamp = time.Now().Add(24 * time.Hour).UnixNano()
	tx.PersistenceFailed(1, variables.IP, persistence.ErrLimit)
	tx.Timestamp = time.Now().UnixNano()
	// The interval ends.
	waf.persistenceReport.next.Store(0)
	waf.persistenceReport.poll.Store(0)
	tx.PersistenceFailed(1, variables.IP, fmt.Errorf("%w %q", ErrInvalidSeconds, "x"))
	if got := log.String(); strings.Count(got, "\n") != 2 ||
		!strings.Contains(got, "changes_dropped=1 invalid_seconds=0") || !strings.Contains(got, "changes_dropped=0 invalid_seconds=1") {
		t.Errorf("logged %s", got)
	}
	if waf.persistenceReport.next.Load() > int64(time.Since(processStart)+persistenceReportInterval) {
		t.Error("the next report waits for the time of a transaction")
	}
}
