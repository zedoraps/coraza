// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package persistence

import (
	"errors"
	"fmt"
	"math"
	"math/rand"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type testClock struct{ now time.Duration }

func (c *testClock) read() time.Duration { return c.now }

func newTestStore(maxBytes int) (*MemoryStore, *testClock) {
	c := &testClock{}
	return NewMemoryStore(MemoryOptions{MaxBytes: maxBytes, Clock: c.read}), c
}

const idle = time.Hour

func ip(key string) ID { return ID{Collection: "IP", Key: key} }

func value(t *testing.T, s *MemoryStore, id ID, name string) string {
	t.Helper()
	v, ok := s.Get(id, name)
	if !ok {
		return "absent"
	}
	return v.Value
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestMemoryStoreOperations(t *testing.T) {
	id := ip("192.0.2.1")
	tests := []struct {
		name string
		do   func(t *testing.T, s *MemoryStore, c *testClock)
		want string
	}{
		{"absent", func(*testing.T, *MemoryStore, *testClock) {}, "absent"},
		{"set", func(t *testing.T, s *MemoryStore, _ *testClock) { must(t, s.Set(id, "x", "a", idle)) }, "a"},
		{"add creates", func(t *testing.T, s *MemoryStore, _ *testClock) { must(t, s.Add(id, "x", 2, idle)) }, "2"},
		{"add to text counts from 0", func(t *testing.T, s *MemoryStore, _ *testClock) {
			must(t, s.Set(id, "x", "abc", idle))
			must(t, s.Add(id, "x", 2, idle))
		}, "2"},
		{"add saturates", func(t *testing.T, s *MemoryStore, _ *testClock) {
			must(t, s.Set(id, "x", strconv.Itoa(math.MaxInt), idle))
			must(t, s.Add(id, "x", 2, idle))
		}, strconv.Itoa(math.MaxInt)},
		{"subtract stops at 0", func(t *testing.T, s *MemoryStore, _ *testClock) {
			must(t, s.Add(id, "x", 2, idle))
			must(t, s.Add(id, "x", math.MinInt, idle))
		}, "0"},
		{"a negative value counts", func(t *testing.T, s *MemoryStore, _ *testClock) {
			must(t, s.Set(id, "x", "-5", idle))
			must(t, s.Add(id, "x", 8, idle))
		}, "3"},
		{"the result stops at 0", func(t *testing.T, s *MemoryStore, _ *testClock) {
			must(t, s.Set(id, "x", "-5", idle))
			must(t, s.Add(id, "x", 3, idle))
		}, "0"},
		{"subtract from the smallest number", func(t *testing.T, s *MemoryStore, _ *testClock) {
			must(t, s.Set(id, "x", strconv.Itoa(math.MinInt), idle))
			must(t, s.Add(id, "x", -1, idle))
		}, "0"},
		{"subtract doesn't create", func(t *testing.T, s *MemoryStore, _ *testClock) { must(t, s.Add(id, "x", -1, idle)) }, "absent"},
		{"delete", func(t *testing.T, s *MemoryStore, _ *testClock) {
			must(t, s.Set(id, "x", "a", idle))
			must(t, s.Delete(id, "x"))
		}, "absent"},
		{"delete drops the expiry", func(t *testing.T, s *MemoryStore, c *testClock) {
			must(t, s.Set(id, "x", "a", idle))
			must(t, s.Expire(id, "x", time.Second, idle))
			must(t, s.Delete(id, "x"))
			must(t, s.Set(id, "x", "b", idle))
			c.now += time.Minute
		}, "b"},
		{"alive before the expiry", func(t *testing.T, s *MemoryStore, c *testClock) {
			must(t, s.Set(id, "x", "a", idle))
			must(t, s.Expire(id, "x", time.Second, idle))
			c.now += time.Second - 1
		}, "a"},
		{"gone at the expiry", func(t *testing.T, s *MemoryStore, c *testClock) {
			must(t, s.Set(id, "x", "a", idle))
			must(t, s.Expire(id, "x", time.Second, idle))
			c.now += time.Second
		}, "absent"},
		{"set keeps the expiry", func(t *testing.T, s *MemoryStore, c *testClock) {
			must(t, s.Set(id, "x", "a", idle))
			must(t, s.Expire(id, "x", time.Second, idle))
			must(t, s.Set(id, "x", "b", idle))
			c.now += time.Second
		}, "absent"},
		{"an expiry waits for its value", func(t *testing.T, s *MemoryStore, c *testClock) {
			must(t, s.Expire(id, "x", time.Second, idle))
			if v, ok := s.Get(id, "x"); ok || v.TTL != time.Second || len(s.All(id)) != 0 {
				t.Errorf("got %+v, %v", v, ok)
			}
			must(t, s.Set(id, "x", "a", idle))
			c.now += time.Second
		}, "absent"},
		{"no time left removes", func(t *testing.T, s *MemoryStore, _ *testClock) {
			must(t, s.Set(id, "x", "a", idle))
			must(t, s.Expire(id, "x", 0, idle))
		}, "absent"},
		{"an endless expiry doesn't overflow", func(t *testing.T, s *MemoryStore, c *testClock) {
			c.now = time.Hour
			must(t, s.Set(id, "x", "a", math.MaxInt64))
			must(t, s.Expire(id, "x", math.MaxInt64, idle))
			c.now += 24 * time.Hour
		}, "a"},
		{"the record expires after its last change", func(t *testing.T, s *MemoryStore, c *testClock) {
			must(t, s.Set(id, "x", "a", idle))
			c.now += idle
		}, "absent"},
		{"a change restarts the idle time", func(t *testing.T, s *MemoryStore, c *testClock) {
			must(t, s.Set(id, "x", "a", idle))
			c.now += idle - 1
			must(t, s.Add(id, "y", 1, idle))
			c.now += idle - 1
		}, "a"},
		{"a longer expiry keeps the record", func(t *testing.T, s *MemoryStore, c *testClock) {
			must(t, s.Set(id, "x", "a", idle))
			must(t, s.Expire(id, "x", 3*idle, idle))
			c.now += 2 * idle
		}, "a"},
		{"without the longer expiry the idle time ends the record", func(t *testing.T, s *MemoryStore, c *testClock) {
			must(t, s.Set(id, "x", "a", idle))
			must(t, s.Set(id, "flag", "1", idle))
			must(t, s.Expire(id, "flag", 24*idle, idle))
			must(t, s.Delete(id, "flag"))
			c.now += idle
		}, "absent"},
		{"own idle time taken back", func(t *testing.T, s *MemoryStore, c *testClock) {
			must(t, s.Expire(id, "", 3*idle, idle))
			must(t, s.Expire(id, "", 0, idle))
			must(t, s.Set(id, "x", "a", idle))
			c.now += idle
		}, "absent"},
		{"own idle time", func(t *testing.T, s *MemoryStore, c *testClock) {
			must(t, s.Expire(id, "", 3*idle, idle))
			must(t, s.Set(id, "x", "a", idle))
			c.now += 2 * idle
		}, "a"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, c := newTestStore(0)
			tc.do(t, s, c)
			if got := value(t, s, id, "x"); got != tc.want {
				t.Errorf("x = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestMemoryStoreLimits(t *testing.T) {
	s, _ := newTestStore(0)
	id := ip("192.0.2.1")
	must(t, s.Set(id, "x", "old", idle))
	for name, err := range map[string]error{
		"value":            s.Set(id, "x", strings.Repeat("v", maxValueLength+1), idle),
		"name":             s.Set(id, strings.Repeat("n", maxNameLength+1), "1", idle),
		"name on expiry":   s.Expire(ip("new"), strings.Repeat("n", maxNameLength+1), time.Hour, idle),
		"no name on a set": s.Set(id, "", "1", idle),
	} {
		if !errors.Is(err, ErrLimit) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if got := value(t, s, id, "x"); got != "old" {
		t.Errorf("a refused value changed the variable to %q", got)
	}
	for i := range maxVariables + 5 {
		if err := s.Add(id, "v"+strconv.Itoa(i), 1, idle); (err != nil) != (i >= maxVariables-1) {
			t.Errorf("variable %d: %v", i, err)
		}
	}
	if st := s.Stats(); st.Records != 1 {
		t.Errorf("a refused change left a record: %+v", st)
	}

	long := strings.Repeat("k", 5000)
	must(t, s.Set(ip(long), "x", "1", idle))
	if value(t, s, ip(long), "x") != "1" || value(t, s, ip(long+"k"), "x") != "absent" {
		t.Error("long keys are mixed up")
	}
	// A client can't reach the record of a long key by sending the hash of it.
	if value(t, s, ip(newRecordKey(long).key), "x") != "absent" {
		t.Error("the hash of a long key is a key of its own")
	}
	if value(t, s, ID{Collection: "SESSION", Key: long}, "x") != "absent" {
		t.Error("collections share a record")
	}
}

// TestMemoryStoreFlood sends keys an attacker chooses through a store that is far
// too small for them.
func TestMemoryStoreFlood(t *testing.T) {
	const maxBytes = 1 << 20
	block := func(s *MemoryStore, id ID) {
		must(t, s.Set(id, "block", "1", idle))
		must(t, s.Expire(id, "block", idle, idle))
	}
	hit := func(s *MemoryStore, id ID, n int) {
		for range n {
			must(t, s.Add(id, "hits", 1, idle))
			must(t, s.Expire(id, "hits", idle, idle))
		}
	}
	client := ip("192.0.2.1")
	tests := []struct {
		name  string
		setup func(s *MemoryStore)
		flood func(s *MemoryStore, id ID)
		check string
		want  string
	}{
		{"a block outlives addresses seen once", func(s *MemoryStore) { block(s, client) },
			func(s *MemoryStore, id ID) { hit(s, id, 1) }, "block", "1"},
		{"a block outlives addresses seen often", func(s *MemoryStore) { block(s, client) },
			func(s *MemoryStore, id ID) { hit(s, id, 4) }, "block", "1"},
		{"a block outlives a flood of blocks", func(s *MemoryStore) { block(s, client) },
			func(s *MemoryStore, id ID) { block(s, id) }, "block", "1"},
		{"a counter outlives addresses seen once", func(s *MemoryStore) { hit(s, client, 5) },
			func(s *MemoryStore, id ID) { hit(s, id, 1) }, "hits", "5"},
		{"a counter doesn't outlive addresses seen often", func(s *MemoryStore) { hit(s, client, 5) },
			func(s *MemoryStore, id ID) { hit(s, id, 4) }, "hits", "absent"},
		{"a counter outlives a flood of sessions", func(s *MemoryStore) { hit(s, client, 5) },
			func(s *MemoryStore, id ID) { hit(s, ID{"SESSION", id.Key}, 4) }, "hits", "5"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, c := newTestStore(maxBytes)
			tc.setup(s)
			for i := range 50_000 {
				c.now += time.Microsecond
				id := ip(fmt.Sprintf("2001:db8:%x:%x::/64", i>>16, i&0xffff))
				tc.flood(s, id)
				// Whatever fills the store, the newest client is counted.
				must(t, s.Add(id, "probe", 1, idle))
				if value(t, s, id, "probe") != "1" {
					t.Fatalf("client %d isn't counted", i)
				}
			}
			if got := value(t, s, client, tc.check); got != tc.want {
				t.Errorf("%s = %s, want %s", tc.check, got, tc.want)
			}
			st := s.Stats()
			if st.Bytes > 2*maxBytes || st.Evicted == 0 {
				t.Errorf("unexpected %+v", st)
			}
			checkInvariants(t, s)
		})
	}
}

// TestMemoryStoreReleasesExpired checks that a flood of blocks gives its space back.
func TestMemoryStoreReleasesExpired(t *testing.T) {
	s, c := newTestStore(1 << 20)
	write := func(prefix string, n int) {
		for i := range n {
			id := ip(prefix + strconv.Itoa(i))
			must(t, s.Set(id, "block", "1", time.Minute))
			must(t, s.Expire(id, "block", time.Minute, time.Minute))
		}
	}
	write("a", 10_000)
	c.now += time.Minute
	before := s.Stats().Evicted
	write("b", 1500)
	for i := range s.shards {
		p := s.shards[i].partitions["IP"]
		for k := range p.records {
			if k.key[0] == 'a' && p.records[k].class == classBlocked {
				t.Fatal("an expired block still takes the space of blocks")
			}
		}
	}
	if got := s.Stats().Evicted; got != before {
		t.Errorf("%d records evicted next to expired ones", got-before)
	}
}

// TestMemoryStoreBytes compares the accounted size with the heap.
func TestMemoryStoreBytes(t *testing.T) {
	heap := func() uint64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	const records = 40_000
	block := func(s *MemoryStore, id ID) {
		must(t, s.Set(id, "block", "1", idle))
		must(t, s.Expire(id, "block", idle, idle))
	}
	for _, tc := range []struct {
		name string
		// heap is the largest heap in percent of the limit.
		heap int
		fill func(s *MemoryStore, c *testClock)
	}{
		{"a million clients", 125, func(s *MemoryStore, _ *testClock) {
			for i := range 1_000_000 {
				id := ip(fmt.Sprintf("2001:db8:%x:%x::/64", i>>16, i&0xffff))
				must(t, s.Add(id, "requests", 1, idle))
				must(t, s.Expire(id, "requests", idle, idle))
			}
		}},
		{"blocks that grow", 125, func(s *MemoryStore, _ *testClock) {
			for i := range records {
				block(s, ip(strconv.Itoa(i)))
			}
			refused := 0
			for i := range records {
				for j := range maxVariables - 1 {
					if s.Set(ip(strconv.Itoa(i)), "v"+strconv.Itoa(j), strings.Repeat("x", maxValueLength), idle) != nil {
						refused++
					}
				}
			}
			if refused == 0 {
				t.Error("nothing was refused")
			}
		}},
		{"records that shrink", 125, func(s *MemoryStore, _ *testClock) {
			for i := range records {
				for j := range maxVariables {
					must(t, s.Add(ip(strconv.Itoa(i)), "v"+strconv.Itoa(j), 1, idle))
				}
				for j := range maxVariables - 1 {
					must(t, s.Delete(ip(strconv.Itoa(i)), "v"+strconv.Itoa(j)))
				}
			}
		}},
		{"large records after many small ones", 140, func(s *MemoryStore, c *testClock) {
			// The maps keep the size they had for the small ones.
			for i := range 1_000_000 {
				must(t, s.Set(ip(strconv.Itoa(i)), "x", "1", idle))
			}
			c.now += idle
			for i := range records {
				for j := range maxVariables {
					must(t, s.Set(ip("large"+strconv.Itoa(i)), "v"+strconv.Itoa(j), strings.Repeat("x", maxValueLength), idle))
				}
			}
		}},
		{"names of all lengths", 125, func(s *MemoryStore, _ *testClock) {
			for i := range records {
				must(t, s.Set(ip(strings.Repeat("k", i%200)+strconv.Itoa(i)), strings.Repeat("n", 1+i%maxNameLength), strings.Repeat("v", i%(maxValueLength+1)), idle))
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := heap()
			s, c := newTestStore(0)
			tc.fill(s, c)
			used := int(heap() - before)
			st := s.Stats()
			t.Logf("%d records, %d bytes accounted, %d on the heap", st.Records, st.Bytes, used)
			if st.Bytes > defaultMaxBytes {
				t.Errorf("%d bytes accounted, limit %d", st.Bytes, defaultMaxBytes)
			}
			if runtime.Compiler == "gc" && used > defaultMaxBytes/100*tc.heap {
				t.Errorf("%d bytes on the heap, limit %d and %d%% of it", used, defaultMaxBytes, tc.heap)
			}
			runtime.KeepAlive(s)
		})
	}
}

// TestMemoryStoreBudget runs random operations on stores that are too small for them.
func TestMemoryStoreBudget(t *testing.T) {
	names := []string{"a", "b", "c", "d", strings.Repeat("n", maxNameLength)}
	for _, maxBytes := range []int{0x1000, 0x10000, 0x40000, 0x100000} {
		rnd := rand.New(rand.NewSource(int64(maxBytes)))
		s, c := newTestStore(maxBytes)
		refused, blocks := 0, 0
		for range 100_000 {
			id := ip(strconv.Itoa(rnd.Intn(300)))
			name := names[rnd.Intn(len(names))]
			if rnd.Intn(3) == 0 {
				name = "v" + strconv.Itoa(rnd.Intn(maxVariables))
			}
			before := s.All(id)
			var err error
			switch rnd.Intn(8) {
			case 0, 1:
				err = s.Set(id, name, strings.Repeat("v", rnd.Intn(maxValueLength+1)), idle)
			case 2, 3:
				err = s.Add(id, name, rnd.Intn(1000)-200, idle)
			case 4, 5:
				err = s.Expire(id, name, time.Duration(rnd.Intn(100))*time.Second, idle)
			case 6:
				err = s.Delete(id, name)
			case 7:
				c.now += time.Duration(rnd.Intn(200)) * time.Millisecond
				continue
			}
			if err != nil {
				refused++
				if after := s.All(id); !reflect.DeepEqual(after, before) {
					t.Fatalf("a refused change left %v, was %v", after, before)
				}
			}
			if st := s.Stats(); st.Bytes > maxBytes {
				t.Fatalf("%d bytes, limit %d", st.Bytes, maxBytes)
			}
		}
		checkInvariants(t, s)
		for i := range s.shards {
			for _, p := range s.shards[i].partitions {
				blocks += p.lru[classBlocked].bytes
			}
		}
		t.Logf("limit %d: %d changes refused, %d bytes of blocks", maxBytes, refused, blocks)
		if refused == 0 || blocks > maxBytes/2 {
			t.Errorf("limit %d: %d changes refused, %d bytes of blocks", maxBytes, refused, blocks)
		}
	}
}

// TestMemoryStoreCollections checks that the names of collections are bounded, and
// that reading creates nothing.
func TestMemoryStoreCollections(t *testing.T) {
	s, _ := newTestStore(0)
	partitions := func() int {
		n := 0
		for i := range s.shards {
			n += len(s.shards[i].partitions)
		}
		return n
	}
	for i := range 1000 {
		id := ID{Collection: strconv.Itoa(i), Key: strconv.Itoa(i)}
		s.Get(id, "x")
		s.All(id)
		must(t, s.Delete(id, "x"))
		must(t, s.Add(id, "x", -1, idle))
		must(t, s.Expire(id, "x", 0, idle))
		must(t, s.Expire(id, "", 0, idle))
	}
	if n := partitions(); n != 0 {
		t.Errorf("%d partitions without a record", n)
	}
	refused := 0
	for i := range 1000 {
		if errors.Is(s.Set(ID{Collection: strconv.Itoa(i), Key: "k" + strconv.Itoa(i)}, "x", "1", idle), ErrLimit) {
			refused++
		}
	}
	if n := partitions(); n > maxCollections*numShards || refused != 1000-n {
		t.Errorf("%d partitions, %d refused", n, refused)
	}
}

// TestMemoryStoreAdmitsBlocks checks that blocks whose time is over don't keep a new
// one from being protected.
func TestMemoryStoreAdmitsBlocks(t *testing.T) {
	s, c := newTestStore(1 << 18)
	block := func(id ID, value string, ttl time.Duration) {
		must(t, s.Set(id, "block", value, time.Second))
		must(t, s.Expire(id, "block", ttl, time.Second))
	}
	for i := range 3000 {
		block(ip("old"+strconv.Itoa(i)), "1", time.Second)
	}
	c.now += time.Minute
	for i := range 20 {
		id := ip("new" + strconv.Itoa(i))
		// Larger than the old ones: one that leaves isn't enough.
		block(id, strings.Repeat("v", maxValueLength), time.Hour)
		key := newRecordKey(id.Key)
		sh, _ := s.lock(key)
		if r := sh.partitions["IP"].records[key]; r == nil || r.class != classBlocked {
			t.Errorf("block %d isn't protected", i)
		}
		sh.mu.Unlock()
	}
	checkInvariants(t, s)
}

// TestMemoryStoreReadsClockLast checks that a request that waited for another one
// doesn't work with the time before it: it would move a deadline back.
func TestMemoryStoreReadsClockLast(t *testing.T) {
	var s *MemoryStore
	key := newRecordKey("a")
	locked := true
	s = NewMemoryStore(MemoryOptions{Clock: func() time.Duration {
		for i := range s.shards {
			if sh := &s.shards[i]; sh.mu.TryLock() {
				sh.mu.Unlock()
			} else {
				return 0
			}
		}
		locked = false
		return 0
	}})
	id := ip(key.key)
	must(t, s.Set(id, "x", "1", idle))
	must(t, s.Add(id, "x", 1, idle))
	must(t, s.Expire(id, "x", idle, idle))
	must(t, s.Expire(id, "", idle, idle))
	s.Get(id, "x")
	s.All(id)
	must(t, s.Delete(id, "x"))
	if !locked {
		t.Error("an operation read the clock without the lock")
	}
}

func TestMemoryStoreConcurrentAdd(t *testing.T) {
	s := NewMemoryStore(MemoryOptions{})
	const clients, adds = 32, 1000
	var wg sync.WaitGroup
	// passed counts who sees at most 5 after adding: a limit checked after the
	// increment can't be passed by adding in parallel.
	var mu sync.Mutex
	passed := 0
	for range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range adds {
				if err := s.Add(ip("a"), "x", 1, idle); err != nil {
					t.Error(err)
				}
				v, _ := s.Get(ip("a"), "x")
				if n, _ := strconv.Atoi(v.Value); n <= 5 {
					mu.Lock()
					passed++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if got := value(t, s, ip("a"), "x"); got != strconv.Itoa(clients*adds) {
		t.Errorf("counted %s, want %d", got, clients*adds)
	}
	if passed > 5 {
		t.Errorf("%d passed a limit of 5", passed)
	}
}

func checkInvariants(t *testing.T, s *MemoryStore) {
	t.Helper()
	for i := range s.shards {
		checkShard(t, &s.shards[i])
	}
}

func checkShard(t *testing.T, s *shard) {
	t.Helper()
	for name, p := range s.partitions {
		if p.bytes() > s.maxBytes {
			t.Fatalf("%s: %d bytes, limit %d", name, p.bytes(), s.maxBytes)
		}
		n := 0
		for c := range p.lru {
			bytes := 0
			var prev *record
			for r := p.lru[c].first; r != nil; prev, r = r, r.next {
				if r.prev != prev || r.class != class(c) || p.records[r.key] != r {
					t.Fatalf("%s: record %q is misfiled", name, r.key.key)
				}
				if r.bytes != r.size() {
					t.Fatalf("%s: record %q takes %d bytes, accounted %d", name, r.key.key, r.size(), r.bytes)
				}
				bytes += r.bytes
				n++
			}
			if p.lru[c].last != prev || bytes != p.lru[c].bytes {
				t.Fatalf("%s: class %d holds %d bytes, accounted %d", name, c, bytes, p.lru[c].bytes)
			}
		}
		if n != len(p.records) {
			t.Fatalf("%s: %d records listed, %d stored", name, n, len(p.records))
		}
	}
}

// FuzzMemoryStore runs operations against a model that has no limits, no classes
// and no shortcuts.
func FuzzMemoryStore(f *testing.F) {
	rnd := rand.New(rand.NewSource(1))
	for range 30 {
		seed := make([]byte, 400)
		rnd.Read(seed)
		f.Add(seed)
	}
	type modelVar struct {
		value    string
		deadline time.Duration
		exists   bool
	}
	type model struct {
		vars      map[string]*modelVar
		idleUntil time.Duration
	}
	deadline := func(m *model) time.Duration {
		d := m.idleUntil
		for _, v := range m.vars {
			d = max(d, v.deadline)
		}
		return d
	}
	f.Fuzz(func(t *testing.T, ops []byte) {
		s, c := newTestStore(0)
		records := map[string]*model{}
		for len(ops) >= 4 {
			op, key, name, arg := ops[0]%6, string('a'+ops[1]%3), string('x'+ops[2]%3), int(ops[3])
			ops = ops[4:]
			for k, m := range records {
				for n, v := range m.vars {
					if v.deadline != 0 && v.deadline <= c.now {
						delete(m.vars, n)
					}
				}
				if deadline(m) <= c.now || len(m.vars) == 0 {
					delete(records, k)
				}
			}
			m := records[key]
			get := func() *modelVar {
				if m == nil {
					m = &model{vars: map[string]*modelVar{}}
					records[key] = m
				}
				if m.vars[name] == nil {
					m.vars[name] = &modelVar{}
				}
				return m.vars[name]
			}
			idle := time.Duration(20 + arg%5)
			changed := true
			switch op {
			case 0:
				must(t, s.Set(ip(key), name, strconv.Itoa(arg-100), idle))
				v := get()
				v.value, v.exists = strconv.Itoa(arg-100), true
			case 1:
				must(t, s.Add(ip(key), name, arg, idle))
				v := get()
				n, _ := strconv.Atoi(v.value)
				v.value, v.exists = strconv.Itoa(max(n+arg, 0)), true
			case 2:
				must(t, s.Add(ip(key), name, -arg-1, idle))
				if changed = m != nil && m.vars[name] != nil && m.vars[name].exists; changed {
					v := get()
					n, _ := strconv.Atoi(v.value)
					v.value = strconv.Itoa(max(n-arg-1, 0))
				}
			case 3:
				must(t, s.Expire(ip(key), name, time.Duration(arg+1), idle))
				get().deadline = c.now + time.Duration(arg+1)
			case 4:
				must(t, s.Delete(ip(key), name))
				if changed = false; m != nil {
					delete(m.vars, name)
				}
			case 5:
				c.now += time.Duration(arg % 32)
				changed = false
			}
			if changed {
				m.idleUntil = c.now + idle
			}
			want := map[string]string{}
			if m := records[key]; m != nil && deadline(m) > c.now {
				for n, v := range m.vars {
					if v.exists && (v.deadline == 0 || v.deadline > c.now) {
						want[n] = v.value
					}
				}
			}
			got := map[string]string{}
			for _, v := range s.All(ip(key)) {
				got[v.Name] = v.Value
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("op %d on %s.%s: got %v, want %v", op, key, name, got, want)
			}
			checkInvariants(t, s)
		}
	})
}

func BenchmarkMemoryStore(b *testing.B) {
	keys := make([]ID, 10_000)
	for i := range keys {
		keys[i] = ip(fmt.Sprintf("2001:db8:0:%x::/64", i))
	}
	for _, goroutines := range []int{1, 8, 32} {
		for _, shared := range []bool{true, false} {
			name := fmt.Sprintf("goroutines=%d/one_key=%v", goroutines, shared)
			b.Run(name, func(b *testing.B) {
				s := NewMemoryStore(MemoryOptions{})
				b.ReportAllocs()
				var wg sync.WaitGroup
				for g := range goroutines {
					wg.Add(1)
					go func() {
						defer wg.Done()
						for i := range b.N / goroutines {
							id := keys[0]
							if !shared {
								id = keys[(g*331+i)%len(keys)]
							}
							_ = s.Add(id, "requests", 1, idle)
							_, _ = s.Get(id, "requests")
						}
					}()
				}
				wg.Wait()
			})
		}
	}
}
