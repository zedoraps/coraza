// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package persistence

import (
	"crypto/sha256"
	"hash/maphash"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxBytes = 16 << 20
	// numShards is how many locks share the records, so that a client that sends
	// a flood of requests doesn't make the others wait.
	numShards = 16

	maxVariables   = 32
	maxNameLength  = 64
	maxValueLength = 512
	// maxKeyLength is the longest key that is stored as it is; longer ones are hashed.
	maxKeyLength = 128
	maxTTL       = 100 * 365 * 24 * time.Hour

	// maxCollections bounds the collections of a shard. Rules use four.
	maxCollections = 8

	// recordBytes is what a record takes besides its variables, with its part of the
	// map. variableBytes is the size of a variable without its strings. The tests
	// compare the sum with the heap.
	recordBytes   = 288
	variableBytes = 48
)

// MemoryOptions configures a MemoryStore. The zero value is what a WAF uses.
type MemoryOptions struct {
	// MaxBytes bounds the memory of each collection. Default: 16 MiB, which is
	// room for some 30,000 clients with two counters.
	MaxBytes int
	// Clock returns the time since a fixed moment. Default: the monotonic clock.
	// It is called with a lock held and must not use the store.
	Clock func() time.Duration
}

// MemoryStats describes what a MemoryStore holds.
type MemoryStats struct {
	Records int
	Bytes   int
	// Evicted counts records that were dropped for space before their time.
	Evicted uint64
}

// MemoryStore keeps records in the memory of the process, within fixed bounds.
type MemoryStore struct {
	clock func() time.Duration
	// seed keeps clients from choosing keys of one shard.
	seed   maphash.Seed
	shards [numShards]shard
}

// shard holds a part of the records, chosen by the hash of their key.
type shard struct {
	maxBytes int

	mu         sync.Mutex
	partitions map[string]*partition
	evicted    uint64
}

var _ Store = (*MemoryStore)(nil)

// class orders records for eviction.
type class uint8

const (
	// classNew holds records whose variables were all written once: clients seen once.
	classNew class = iota
	// classCounted holds records with a variable that was written again.
	classCounted
	// classBlocked holds records with a variable that was set, not counted, and
	// has a running expiry: the way rules write a block. They aren't evicted.
	classBlocked
	numClasses
)

// partition holds the records of one collection.
type partition struct {
	records map[recordKey]*record
	lru     [numClasses]recordList
}

type recordKey struct {
	key    string
	hashed bool
}

type record struct {
	key        recordKey
	prev, next *record
	variables  []variable
	// idle is the record's own idle time, 0 for the caller's.
	idle time.Duration
	// idleUntil is when the record expires unless a variable expires later.
	idleUntil time.Duration
	bytes     int
	class     class
	// rewritten is true once a variable that had a value got another one.
	rewritten bool
}

type variable struct {
	name  string
	value string
	// deadline is 0 without an expiry.
	deadline time.Duration
	// exists is false for an expiry that waits for a value.
	exists bool
	// counted is true if the value comes from Add.
	counted bool
}

// NewMemoryStore creates a MemoryStore.
func NewMemoryStore(opts MemoryOptions) *MemoryStore {
	s := &MemoryStore{clock: opts.Clock, seed: maphash.MakeSeed()}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = defaultMaxBytes
	}
	for i := range s.shards {
		s.shards[i].maxBytes = opts.MaxBytes / numShards
		s.shards[i].partitions = map[string]*partition{}
	}
	if s.clock == nil {
		start := time.Now()
		s.clock = func() time.Duration { return time.Since(start) }
	}
	return s
}

// Stats returns what the store holds.
func (m *MemoryStore) Stats() MemoryStats {
	var st MemoryStats
	for i := range m.shards {
		s := &m.shards[i]
		s.mu.Lock()
		st.Evicted += s.evicted
		for _, p := range s.partitions {
			st.Records += len(p.records)
			st.Bytes += p.bytes()
		}
		s.mu.Unlock()
	}
	return st
}

// lock locks the shard of a key and reads the clock. The time is read under the lock,
// so that a request that waited for it doesn't work with an older time than the one
// before.
func (m *MemoryStore) lock(key recordKey) (*shard, time.Duration) {
	s := &m.shards[maphash.String(m.seed, key.key)%numShards]
	s.mu.Lock()
	return s, m.clock()
}

// Get implements Store.
func (m *MemoryStore) Get(id ID, name string) (Variable, bool) {
	key := newRecordKey(id.Key)
	s, now := m.lock(key)
	defer s.mu.Unlock()
	r := s.find(s.partitions[id.Collection], key, now)
	if r == nil {
		return Variable{}, false
	}
	i := r.index(name)
	if i < 0 {
		return Variable{}, false
	}
	return r.variables[i].export(now), r.variables[i].exists
}

// All implements Store.
func (m *MemoryStore) All(id ID) []Variable {
	key := newRecordKey(id.Key)
	s, now := m.lock(key)
	defer s.mu.Unlock()
	r := s.find(s.partitions[id.Collection], key, now)
	if r == nil {
		return nil
	}
	res := make([]Variable, 0, len(r.variables))
	for _, v := range r.variables {
		if v.exists {
			res = append(res, v.export(now))
		}
	}
	return res
}

// Set implements Store.
func (m *MemoryStore) Set(id ID, name, value string, idle time.Duration) error {
	if len(value) > maxValueLength {
		return ErrLimit
	}
	return m.update(id, name, idle, true, func(r *record, v *variable, _ time.Duration) {
		r.rewritten = r.rewritten || v.exists
		v.value, v.exists, v.counted = strings.Clone(value), true, false
	})
}

// Add implements Store.
func (m *MemoryStore) Add(id ID, name string, delta int, idle time.Duration) error {
	return m.update(id, name, idle, delta >= 0, func(r *record, v *variable, _ time.Duration) {
		n, err := strconv.Atoi(v.value)
		if err != nil {
			n = 0
		}
		switch {
		case delta > 0 && n > math.MaxInt-delta:
			n = math.MaxInt
		case delta < 0 && n < 0:
			// The sum could wrap around.
			n = 0
		default:
			n = max(n+delta, 0)
		}
		r.rewritten = r.rewritten || v.exists
		v.value, v.exists, v.counted = strconv.Itoa(n), true, true
	})
}

// Expire implements Store.
func (m *MemoryStore) Expire(id ID, name string, ttl, idle time.Duration) error {
	ttl = min(ttl, maxTTL)
	if name == "" {
		return m.setIdle(id, max(ttl, 0), idle)
	}
	if ttl <= 0 {
		return m.Delete(id, name)
	}
	return m.update(id, name, idle, true, func(_ *record, v *variable, now time.Duration) {
		v.deadline = now + ttl
	})
}

// Delete implements Store.
func (m *MemoryStore) Delete(id ID, name string) error {
	key := newRecordKey(id.Key)
	s, now := m.lock(key)
	defer s.mu.Unlock()
	p := s.partitions[id.Collection]
	r := s.find(p, key, now)
	if r == nil {
		return nil
	}
	if i := r.index(name); i >= 0 {
		r.variables = slices.Delete(r.variables, i, i+1)
		// The time of the last change isn't moved: nothing is stored that needs it.
		s.shrunk(p, r, now)
	}
	return nil
}

// update changes a variable with f. Without create, a variable that has no value is
// left alone. If the result doesn't fit, everything stays as it was.
func (m *MemoryStore) update(id ID, name string, idle time.Duration, create bool, f func(r *record, v *variable, now time.Duration)) error {
	if name == "" || len(name) > maxNameLength {
		return ErrLimit
	}
	key := newRecordKey(id.Key)
	s, now := m.lock(key)
	defer s.mu.Unlock()
	p := s.partitions[id.Collection]
	p.reap(s, now)
	r := s.find(p, key, now)
	i := -1
	if r != nil {
		i = r.index(name)
	}
	if !create && (i < 0 || !r.variables[i].exists) {
		return nil
	}
	if r == nil {
		r = &record{key: key}
	}
	before, rewritten := r.variables, r.rewritten
	var old variable
	if i >= 0 {
		old = before[i]
	} else {
		if len(before) >= maxVariables {
			return ErrLimit
		}
		i = len(before)
		r.variables = append(r.variables, variable{name: strings.Clone(name)})
	}
	v := &r.variables[i]
	f(r, v, now)
	if s.publish(p, id.Collection, r, now) {
		r.touch(now, idle)
		return nil
	}
	*v = old
	r.variables, r.rewritten = before, rewritten
	return ErrLimit
}

// setIdle gives the record an idle time of its own, or takes it away if own is 0.
func (m *MemoryStore) setIdle(id ID, own, idle time.Duration) error {
	key := newRecordKey(id.Key)
	s, now := m.lock(key)
	defer s.mu.Unlock()
	p := s.partitions[id.Collection]
	p.reap(s, now)
	r := s.find(p, key, now)
	if r == nil {
		if own == 0 {
			return nil
		}
		r = &record{key: key}
	}
	before := r.idle
	r.idle = own
	if r.empty() {
		p.remove(r)
		return nil
	}
	if !s.publish(p, id.Collection, r, now) {
		r.idle = before
		return ErrLimit
	}
	r.touch(now, idle)
	return nil
}

// find returns a record, or nil if there is none. The variables that have expired
// are gone. It doesn't create anything: a request may ask for any key.
func (s *shard) find(p *partition, key recordKey, now time.Duration) *record {
	if p == nil {
		return nil
	}
	r := p.records[key]
	switch {
	case r == nil:
		return nil
	case r.prune(now):
		if !s.shrunk(p, r, now) {
			return nil
		}
	case r.deadline() <= now:
		p.remove(r)
		return nil
	default:
		p.lru[r.class].touch(r)
	}
	return r
}

func newRecordKey(key string) recordKey {
	if len(key) <= maxKeyLength {
		return recordKey{key: key}
	}
	sum := sha256.Sum256([]byte(key))
	return recordKey{key: string(sum[:]), hashed: true}
}

// shrunk files a record that lost variables, and reports whether it is still there.
func (s *shard) shrunk(p *partition, r *record, now time.Duration) bool {
	if len(r.variables) == 0 {
		r.variables = nil
	} else if cap(r.variables) >= 2*len(r.variables) {
		// The array keeps its size otherwise.
		r.variables = append(make([]variable, 0, len(r.variables)), r.variables...)
	}
	if r.empty() || r.deadline() <= now {
		p.remove(r)
		return false
	}
	p.lru[r.class].unlink(r)
	r.bytes = r.size()
	if r.class == classBlocked {
		r.class = r.classify()
	}
	p.lru[r.class].pushBack(r)
	return true
}

// publish stores a new or changed record and makes room for it. It returns false if
// the record doesn't fit next to the blocks that are in place; p is unchanged then.
func (s *shard) publish(p *partition, collection string, r *record, now time.Duration) bool {
	stored := p != nil && p.records[r.key] == r
	if p == nil {
		if len(s.partitions) >= maxCollections || len(collection) > maxNameLength {
			return false
		}
		p = &partition{records: map[recordKey]*record{}}
	}
	size, c := r.size(), r.classify()
	// blocked is what the blocks of other records take.
	blocked, wasBlocked := p.lru[classBlocked].bytes, stored && r.class == classBlocked
	if wasBlocked {
		blocked -= r.bytes
	}
	if c == classBlocked {
		// Half of the space is for blocks.
		if blocked+size > s.maxBytes/2 {
			blocked -= p.reapBlocked(r, s, now, blocked+size-s.maxBytes/2)
		}
		if blocked+size > s.maxBytes/2 {
			if wasBlocked {
				return false
			}
			// Past it, a block is kept like a counter.
			c = classCounted
		}
	}
	if blocked+size > s.maxBytes {
		return false
	}
	if stored {
		p.lru[r.class].unlink(r)
	} else {
		if s.partitions[collection] == nil {
			s.partitions[strings.Clone(collection)] = p
		}
		if !r.key.hashed {
			r.key.key = strings.Clone(r.key.key)
		}
		p.records[r.key] = r
	}
	for p.bytes()+size > s.maxBytes {
		victim := p.victim(s.maxBytes)
		if victim.deadline() > now {
			s.evicted++
		}
		p.remove(victim)
	}
	r.bytes, r.class = size, c
	p.lru[c].pushBack(r)
	return true
}

func (p *partition) bytes() int {
	return p.lru[classNew].bytes + p.lru[classCounted].bytes + p.lru[classBlocked].bytes
}

// victim returns the record to evict. New records leave first, but keep a quarter
// of the space, so that they live long enough to be counted.
func (p *partition) victim(maxBytes int) *record {
	if p.lru[classNew].first != nil && (p.lru[classNew].bytes > maxBytes/4 || p.lru[classCounted].first == nil) {
		return p.lru[classNew].first
	}
	return p.lru[classCounted].first
}

// reap does a constant amount of cleaning for each change: it drops expired
// records at the old ends, and looks at one blocked record in turn.
func (p *partition) reap(s *shard, now time.Duration) {
	if p == nil {
		return
	}
	for _, c := range [...]class{classNew, classCounted} {
		for range 2 {
			if r := p.lru[c].first; r != nil && r.deadline() <= now {
				p.remove(r)
			}
		}
	}
	if r := p.lru[classBlocked].first; r != nil {
		s.find(p, r.key, now)
	}
}

// reapBlocked drops expired blocks until need bytes of their space are free, and
// returns how many are. It gives up after a few blocks that still run. It doesn't look
// at the record keep.
func (p *partition) reapBlocked(keep *record, s *shard, now time.Duration, need int) int {
	before := p.lru[classBlocked].bytes
	for running := 0; running < 8 && before-p.lru[classBlocked].bytes < need; {
		r := p.lru[classBlocked].first
		if r == nil {
			break
		}
		if r == keep {
			p.lru[classBlocked].touch(r)
			running++
			continue
		}
		if s.find(p, r.key, now) != nil && r.class == classBlocked {
			running++
		}
	}
	return before - p.lru[classBlocked].bytes
}

func (p *partition) remove(r *record) {
	p.lru[r.class].unlink(r)
	delete(p.records, r.key)
}

// size returns the memory a record takes.
func (r *record) size() int {
	n := recordBytes + allocated(len(r.key.key)) + variableBytes*cap(r.variables)
	for _, v := range r.variables {
		n += allocated(len(v.name)) + allocated(len(v.value))
	}
	return n
}

// allocated returns the memory a string of n bytes takes: the allocator rounds up.
func allocated(n int) int {
	if n > 256 {
		return (n + 31) &^ 31
	}
	return (n + 15) &^ 15
}

// touch restarts the idle time after a change.
func (r *record) touch(now, idle time.Duration) {
	if r.idle > 0 {
		idle = r.idle
	}
	r.idleUntil = now + min(idle, maxTTL)
}

// deadline returns when the record expires.
func (r *record) deadline() time.Duration {
	d := r.idleUntil
	for i := range r.variables {
		d = max(d, r.variables[i].deadline)
	}
	return d
}

// prune drops the variables that have expired and reports whether there were any.
func (r *record) prune(now time.Duration) bool {
	n := len(r.variables)
	r.variables = slices.DeleteFunc(r.variables, func(v variable) bool { return v.deadline != 0 && v.deadline <= now })
	return len(r.variables) != n
}

// empty reports whether r holds nothing worth keeping.
func (r *record) empty() bool {
	return len(r.variables) == 0 && r.idle == 0
}

func (r *record) classify() class {
	for _, v := range r.variables {
		if v.exists && !v.counted && v.deadline != 0 {
			return classBlocked
		}
	}
	if r.rewritten {
		return classCounted
	}
	return classNew
}

func (r *record) index(name string) int {
	for i := range r.variables {
		if r.variables[i].name == name {
			return i
		}
	}
	return -1
}

func (v *variable) export(now time.Duration) Variable {
	res := Variable{Name: v.name, Value: v.value}
	if v.deadline != 0 {
		res.TTL = v.deadline - now
	}
	return res
}

// recordList is a doubly linked list of records, the least recently used first.
type recordList struct {
	first, last *record
	bytes       int
}

func (l *recordList) pushBack(r *record) {
	r.prev, r.next = l.last, nil
	if l.last != nil {
		l.last.next = r
	} else {
		l.first = r
	}
	l.last = r
	l.bytes += r.bytes
}

func (l *recordList) unlink(r *record) {
	if r.prev != nil {
		r.prev.next = r.next
	} else {
		l.first = r.next
	}
	if r.next != nil {
		r.next.prev = r.prev
	} else {
		l.last = r.prev
	}
	l.bytes -= r.bytes
}

func (l *recordList) touch(r *record) {
	if l.last != r {
		l.unlink(r)
		l.pushBack(r)
	}
}
