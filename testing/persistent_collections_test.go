// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// The transaction pool of TinyGo builds isn't safe for the parallel requests here.
//go:build !tinygo

package testing

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/experimental/persistence"
)

// These tests can't be profiles: each is about several requests to one WAF, and
// about time.

// guide returns the example rules of docs/persistent-collections.md, so that what
// the guide recommends is what is tested.
func guide(t testing.TB, ids ...string) string {
	t.Helper()
	doc, err := os.ReadFile("../docs/persistent-collections.md")
	if err != nil {
		t.Fatal(err)
	}
	var res strings.Builder
	for _, id := range ids {
		found := false
		for _, m := range regexp.MustCompile("(?s)```seclang\n(.*?)```").FindAllStringSubmatch(string(doc), -1) {
			if strings.Contains(m[1], "id:"+id+",") {
				res.WriteString(m[1])
				found = true
			}
		}
		if !found {
			t.Fatalf("no example with rule %s", id)
		}
	}
	return res.String()
}

// TestPersistentExamplesLoad loads every example with persistent collections in the
// documentation and in doc comments.
func TestPersistentExamplesLoad(t *testing.T) {
	var files []string
	for _, pattern := range []string{"../docs/*.md", "../docs/adr/0085-*.md", "../*.go", "../internal/*/*.go", "../experimental/*.go"} {
		m, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	block := regexp.MustCompile("(?s)```seclang\n(.*?)```")
	comment := regexp.MustCompile(`(?m)^\s*// ?`)
	uses := regexp.MustCompile(`(?i)initcol|setsid|setuid|expirevar|SecCollectionTimeout|ipv6Net64|\b(ip|global|session|user)[.:]`)
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		text, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range block.FindAllStringSubmatch(comment.ReplaceAllString(string(text), ""), -1) {
			if !uses.MatchString(m[1]) {
				continue
			}
			n++
			if _, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(m[1])); err != nil {
				t.Errorf("%s: %v in\n%s", f, err, m[1])
			}
		}
	}
	t.Logf("%d examples", n)
	if n < 10 {
		t.Errorf("only %d examples found", n)
	}
}

const (
	guideKey          = "100000"
	guideFailedLogins = "100010"
	guideRate         = "100020"
	guideStrict       = "100030"
)

type stateful struct {
	t     testing.TB
	waf   coraza.WAF
	now   atomic.Int64
	store *persistence.MemoryStore
}

func newStateful(t testing.TB, maxBytes int, rules ...string) *stateful {
	t.Helper()
	s := &stateful{t: t}
	s.store = persistence.NewMemoryStore(persistence.MemoryOptions{
		MaxBytes: maxBytes,
		Clock:    func() time.Duration { return time.Duration(s.now.Load()) },
	})
	s.waf = s.newWAF(rules...)
	return s
}

func (s *stateful) newWAF(rules ...string) coraza.WAF {
	s.t.Helper()
	cfg := experimental.WAFConfigWithPersistence(coraza.NewWAFConfig(), s.store).
		WithRootFS(os.DirFS("testdata/persistent_collections"))
	for _, r := range rules {
		cfg = cfg.WithDirectives(r)
	}
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		s.t.Fatal(err)
	}
	return waf
}

func (s *stateful) sleep(d time.Duration) { s.now.Add(int64(d)) }

type call struct {
	ip, method, uri, auth, agent string
	// status is what the application answers.
	status int
	// hangsUp is set if the client is gone before the application answers. The
	// connector then has no response for the WAF.
	hangsUp bool
	// during runs while the application works on the request.
	during func()
}

// do sends a request through all phases, as a connector does, and returns the
// status the client gets.
func (s *stateful) do(c call) int {
	return send(s.waf, c)
}

func send(waf coraza.WAF, c call) int {
	tx := waf.NewTransaction()
	defer tx.Close()
	defer tx.ProcessLogging()
	if tx.IsRuleEngineOff() {
		return c.status
	}
	if c.method == "" {
		c.method = "GET"
	}
	if c.uri == "" {
		c.uri = "/"
	}
	tx.ProcessConnection(c.ip, 1234, "192.0.2.254", 443)
	tx.ProcessURI(c.uri, c.method, "HTTP/1.1")
	if c.auth != "" {
		tx.AddRequestHeader("Authorization", c.auth)
	}
	tx.AddRequestHeader("User-Agent", c.agent)
	if it := tx.ProcessRequestHeaders(); it != nil {
		return it.Status
	}
	if it, err := tx.ProcessRequestBody(); err != nil || it != nil {
		return it.Status
	}
	if c.during != nil {
		c.during()
	}
	if c.hangsUp {
		return 0
	}
	if it := tx.ProcessResponseHeaders(c.status, "HTTP/1.1"); it != nil {
		return it.Status
	}
	return c.status
}

func (s *stateful) want(status int, c call) {
	s.t.Helper()
	if got := s.do(c); got != status {
		s.t.Errorf("%+v: got status %d, want %d", c, got, status)
	}
}

func (s *stateful) ip(key, name string) string {
	v, _ := s.store.Get(persistence.ID{Collection: "IP", Key: key}, name)
	return v.Value
}

const (
	client  = "192.0.2.1"
	client2 = "198.51.100.1"
)

func TestPersistentFailedLogins(t *testing.T) {
	wrong := call{ip: client, auth: "Basic d3Jvbmc=", status: 401}
	right := call{ip: client, auth: "Basic cmlnaHQ=", status: 200}
	noCredentials := call{ip: client, status: 401}
	rules := []string{guide(t, guideKey, guideFailedLogins)}

	t.Run("block and expiry", func(t *testing.T) {
		s := newStateful(t, 0, rules...)
		for range 20 {
			s.want(401, noCredentials)
		}
		for range 5 {
			s.want(401, wrong)
		}
		s.want(429, wrong)
		s.want(429, right)
		s.want(401, noCredentials)
		s.want(200, call{ip: client2, auth: "x", status: 200})
		s.sleep(900*time.Second - 1)
		s.want(429, right)
		s.sleep(1)
		s.want(200, right)
		s.want(401, wrong)
	})
	t.Run("the window is fixed", func(t *testing.T) {
		s := newStateful(t, 0, rules...)
		for range 20 {
			// 4 failures in each window of 600 seconds
			s.want(401, wrong)
			s.sleep(150 * time.Second)
		}
		s.want(200, right)
	})
	t.Run("IPv6 clients share their network", func(t *testing.T) {
		s := newStateful(t, 0, rules...)
		for i := range 5 {
			s.want(401, call{ip: fmt.Sprintf("2001:db8:1:2:%x::1", i), auth: "x", status: 401})
		}
		s.want(429, call{ip: "2001:db8:1:2:ffff::1", auth: "x", status: 200})
		s.want(200, call{ip: "2001:db8:1:3::1", auth: "x", status: 200})
		if got := s.ip("2001:db8:1:2::/64", "login_block"); got != "1" {
			t.Errorf("block is %q", got)
		}
	})
	t.Run("DetectionOnly counts and doesn't block", func(t *testing.T) {
		s := newStateful(t, 0, append(rules, "SecRuleEngine DetectionOnly")...)
		for range 7 {
			s.want(401, wrong)
		}
		if got := s.ip(client, "login_block"); got != "1" {
			t.Errorf("block is %q", got)
		}
	})
	t.Run("engine switched off by a rule", func(t *testing.T) {
		s := newStateful(t, 0, append(rules, `SecRule REQUEST_FILENAME "@beginsWith /off" "id:1,phase:1,pass,nolog,ctl:ruleEngine=Off"`)...)
		off := wrong
		off.uri = "/off"
		for range 7 {
			s.want(401, off)
		}
		if got := s.ip(client, "login_failures"); got != "" {
			t.Errorf("counted %q", got)
		}
	})
	t.Run("parallel guesses", func(t *testing.T) {
		// All requests reach the application before the first answer: none of them
		// can be known to be wrong, so all pass.
		s := newStateful(t, 0, rules...)
		if passed := s.parallel(100, wrong); passed != 100 {
			t.Errorf("%d passed", passed)
		}
		s.want(429, right)
		// Failures that were counted after the block began don't count after its end.
		s.sleep(900 * time.Second)
		for range 5 {
			s.want(401, wrong)
		}
		s.want(429, wrong)
	})
	t.Run("parallel guesses, counted in the request phase", func(t *testing.T) {
		s := newStateful(t, 0, guide(t, guideKey, guideStrict))
		login := call{ip: client, method: "POST", uri: "/login", status: 401}
		passed := s.parallel(100, login)
		if passed > 5 {
			t.Errorf("%d passed a limit of 5", passed)
		}
		// Refused requests count while they are checked, so fewer than 5 may have
		// passed. The rest of the limit is still there.
		for range 5 - passed {
			s.want(401, login)
		}
		s.want(429, login)
		s.want(200, call{ip: client, status: 200})
		s.sleep(600 * time.Second)
		login.status = 200
		for range 50 {
			s.want(200, login)
		}
		if got := s.ip(client, "login_tries"); got != "0" {
			t.Errorf("%s tries left after successful logins", got)
		}
	})
	t.Run("guesses without waiting for the answer", func(t *testing.T) {
		s := newStateful(t, 0, guide(t, guideKey, guideStrict))
		guess := call{ip: client, method: "POST", uri: "/login", hangsUp: true}
		for range 5 {
			s.want(0, guess)
		}
		s.want(429, guess)
		// Refused attempts are given back, those without an answer aren't.
		if got := s.ip(client, "login_tries"); got != "5" {
			t.Errorf("%s tries counted", got)
		}
		s.sleep(600 * time.Second)
		if passed := s.parallel(100, guess); passed > 5 {
			t.Errorf("%d passed a limit of 5", passed)
		}
	})
	t.Run("only a successful login is given back", func(t *testing.T) {
		for status, want := range map[int]string{200: "0", 204: "0", 302: "0", 303: "0", 400: "1", 401: "1", 403: "1", 429: "1", 500: "1", 502: "1"} {
			s := newStateful(t, 0, guide(t, guideKey, guideStrict))
			s.want(status, call{ip: client, method: "POST", uri: "/login", status: status})
			if got := s.ip(client, "login_tries"); got != want {
				t.Errorf("%s tries counted after status %d, want %s", got, status, want)
			}
		}
	})
	t.Run("DetectionOnly gives an attempt back once", func(t *testing.T) {
		s := newStateful(t, 0, guide(t, guideKey, guideStrict), "SecRuleEngine DetectionOnly")
		for range 7 {
			s.want(401, call{ip: client, method: "POST", uri: "/login", status: 401})
		}
		s.want(200, call{ip: client, method: "POST", uri: "/login", status: 200})
		if got := s.ip(client, "login_tries"); got != "5" {
			t.Errorf("%s tries counted", got)
		}
	})
}

// The login pattern of many public rule sets: phase 5 tells a failure from the status,
// a success resets the counter, and the block is a flag with its own time from a macro.
func TestPersistentBlockFlag(t *testing.T) {
	s := newStateful(t, 0, `
SecAction "id:1,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR},setvar:tx.block_time=300"
SecRule IP:bf_block "@eq 1" "id:2,phase:2,deny,status:403,nolog"
SecRule RESPONSE_STATUS "@streq 302" "id:3,phase:5,pass,nolog,setvar:!ip.bf_counter"
SecRule RESPONSE_STATUS "@streq 200" "id:4,phase:5,pass,nolog,setvar:ip.bf_counter=+1,expirevar:ip.bf_counter=60"
SecRule IP:bf_counter "@ge 3" "id:5,phase:5,pass,nolog,setvar:ip.bf_block=1,expirevar:ip.bf_block=%{tx.block_time},setvar:!ip.bf_counter"
`)
	failure, success := call{ip: client, status: 200}, call{ip: client, status: 302}
	s.want(200, failure)
	s.want(200, failure)
	s.want(302, success)
	if got := s.ip(client, "bf_counter"); got != "" {
		t.Errorf("counter is %q after a success", got)
	}
	s.want(200, failure)
	s.want(200, failure)
	s.want(200, failure)
	if got := s.ip(client, "bf_counter"); got != "" {
		t.Errorf("counter is %q after the block", got)
	}
	s.sleep(300*time.Second - 1)
	s.want(403, success)
	s.sleep(1)
	s.want(302, success)
}

// parallel sends n requests that are all in flight before the first is answered,
// and returns how many reached the application.
func (s *stateful) parallel(n int, c call) int {
	var arrived atomic.Int64
	var decided, done sync.WaitGroup
	decided.Add(n)
	for range n {
		done.Add(1)
		go func() {
			defer done.Done()
			passed := false
			c := c
			c.during = func() {
				passed = true
				arrived.Add(1)
				decided.Done()
				decided.Wait()
			}
			s.do(c)
			if !passed {
				decided.Done()
			}
		}()
	}
	done.Wait()
	return int(arrived.Load())
}

func TestPersistentCountIsExact(t *testing.T) {
	// The request is counted in each phase, and also if it is denied.
	s := newStateful(t, 0, guide(t, guideKey), `
		SecAction "id:1,phase:1,pass,nolog,setvar:ip.phase1=+1"
		SecRule REQUEST_URI "@streq /denied" "id:2,phase:2,deny,nolog"
		SecAction "id:3,phase:3,pass,nolog,setvar:ip.phase3=+1"
		SecAction "id:5,phase:5,pass,nolog,setvar:ip.phase5=+1"`)
	const n = 100
	var wg sync.WaitGroup
	for i := range 2 * n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.do(call{ip: client, uri: []string{"/", "/denied"}[i%2], status: 200})
		}()
	}
	wg.Wait()
	for name, want := range map[string]string{"phase1": "200", "phase3": "100", "phase5": "200"} {
		if got := s.ip(client, name); got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
}

// TestPersistentRateLimit replays a trace with the shape of real traffic: a normal
// client sends up to 131 requests in a minute, a scanner 553 in a second.
func TestPersistentRateLimit(t *testing.T) {
	s := newStateful(t, 0, guide(t, guideKey, guideRate))
	perMinute := []int{1, 1, 1, 2, 5, 20, 82, 131}
	for minute := range 30 {
		for second := range 60 {
			for i := range 40 {
				n := perMinute[i%len(perMinute)]
				// Spread over the minute, or as a page load at its start
				sends := n / 60
				if second < n%60 {
					sends++
				}
				if i%2 == 0 {
					sends = 0
					if second == 0 {
						sends = n
					}
				}
				for range sends {
					s.want(200, call{ip: fmt.Sprintf("203.0.113.%d", i+1), status: 200})
				}
			}
			if minute == 10 && second == 30 {
				passed := 0
				for range 553 {
					if s.do(call{ip: client, status: 200}) == 200 {
						passed++
					}
				}
				if passed != 300 {
					t.Errorf("%d requests of the burst passed, want 300", passed)
				}
			}
			s.sleep(time.Second)
		}
	}
}

// TestPersistentRateLimitParallel sends requests that pass the check of the block before
// the limit is reached, and are counted after it.
func TestPersistentRateLimitParallel(t *testing.T) {
	for range 5 {
		s := newStateful(t, 0, guide(t, guideKey, guideRate))
		c := call{ip: client, status: 200}
		if passed := s.parallel(3000, c); passed > 300 {
			t.Errorf("%d passed a limit of 300", passed)
		}
		s.want(429, c)
		// The window began before the block, so the count is gone when the block ends.
		s.sleep(60*time.Second - 1)
		s.want(429, c)
		s.sleep(1)
		for range 300 {
			s.want(200, c)
		}
		s.want(429, c)
	}
}

// TestPersistentFlood sends each request of an attacker from another network and
// with another session, while a client is blocked and another one works.
func TestPersistentFlood(t *testing.T) {
	// More than twice what the store has room for
	const requests = 200_000
	s := newStateful(t, 0, guide(t, guideKey, guideFailedLogins, guideRate),
		`SecRule REQUEST_HEADERS:User-Agent "@rx ." "id:1,phase:1,pass,nolog,setsid:%{MATCHED_VAR},setvar:session.requests=+1"`)
	for range 5 {
		s.want(401, call{ip: client, auth: "x", status: 401})
	}
	s.want(429, call{ip: client, auth: "x", status: 200})
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	latency := func(network string, stop <-chan struct{}) (p50, p99 time.Duration) {
		var d []time.Duration
		for stopped := false; len(d) < 50_000 && (!stopped || len(d) < 1000); {
			select {
			case <-stop:
				stopped = true
			default:
			}
			start := time.Now()
			s.want(200, call{ip: fmt.Sprintf("%s.%d", network, len(d)/200+1), auth: "x", status: 200})
			d = append(d, time.Since(start))
			time.Sleep(20 * time.Microsecond)
		}
		slices.Sort(d)
		return d[len(d)/2], d[len(d)*99/100]
	}
	quiet := make(chan struct{})
	time.AfterFunc(300*time.Millisecond, func() { close(quiet) })
	quiet50, quiet99 := latency("198.51.100", quiet)
	before := heap()

	var wg sync.WaitGroup
	const senders = 8
	for g := range senders {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := g; i < requests; i += senders {
				send(s.waf, call{ip: fmt.Sprintf("2001:db8:%x:%x::1", i>>16, i&0xffff), agent: fmt.Sprintf("session%d", i), status: 200})
			}
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	start := time.Now()
	flood50, flood99 := latency("203.0.113", done)
	<-done
	duration := time.Since(start)
	s.want(429, call{ip: client, auth: "x", status: 200})
	if got := s.ip(client, "login_block"); got != "1" {
		t.Errorf("block is %q", got)
	}
	st := s.store.Stats()
	grown := heap() - min(before, heap())
	t.Logf("%d requests in %v: %+v, heap +%d KiB; another client p50 %v -> %v, p99 %v -> %v",
		requests, duration.Round(time.Millisecond), st, grown>>10, quiet50, flood50, quiet99, flood99)
	// IP and SESSION
	if st.Bytes > 2*16<<20 || grown > 2*20<<20 {
		t.Errorf("%d bytes accounted, %d on the heap", st.Bytes, grown)
	}
	if flood99 > 100*time.Millisecond {
		t.Errorf("another client waits %v", flood99)
	}
}

func TestPersistentStoreAcrossWAFs(t *testing.T) {
	wrong := call{ip: client, auth: "x", status: 401}
	rules := guide(t, guideKey, guideFailedLogins)
	block := func(s *stateful, waf coraza.WAF) {
		for range 5 {
			send(waf, wrong)
		}
	}
	t.Run("own state by default", func(t *testing.T) {
		s := newStateful(t, 0, rules)
		block(s, s.waf)
		other, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(rules))
		if err != nil {
			t.Fatal(err)
		}
		if got := send(other, wrong); got != 401 {
			t.Errorf("got %d", got)
		}
	})
	t.Run("a new WAF takes over with other limits", func(t *testing.T) {
		s := newStateful(t, 0, rules)
		old := s.waf
		for range 2 {
			send(old, wrong)
		}
		// A request that began before the reload ends after it.
		s.do(call{ip: client, auth: "x", status: 401, during: func() {
			s.waf = s.newWAF(strings.NewReplacer(`"@ge 5"`, `"@ge 4"`, "login_failures=600", "login_failures=60").Replace(rules))
		}})
		if got := s.ip(client, "login_failures"); got != "3" {
			t.Errorf("%s failures", got)
		}
		// The window that is running keeps its 600 seconds.
		s.sleep(500 * time.Second)
		s.want(401, wrong)
		s.want(429, wrong)
	})
	t.Run("a configuration that doesn't load changes nothing", func(t *testing.T) {
		s := newStateful(t, 0, rules)
		block(s, s.waf)
		if _, err := coraza.NewWAF(experimental.WAFConfigWithPersistence(coraza.NewWAFConfig(), s.store).
			WithDirectives(rules + "\nSecRule IP:x")); err == nil {
			t.Fatal("expected an error")
		}
		s.want(429, wrong)
	})
}

func TestPersistentReport(t *testing.T) {
	var log bytes.Buffer
	cfg := coraza.NewWAFConfig().
		WithDebugLogger(debuglog.Default().WithLevel(debuglog.LevelWarn).WithOutput(&log)).
		WithDirectives(guide(t, guideKey) + `
		SecAction "id:1,phase:1,pass,nolog,setvar:session.x=1,initcol:ip=other,setvar:ip.agent=%{REQUEST_HEADERS.User-Agent}"
		SecAction "id:2,phase:1,pass,nolog,setvar:ip.block=1,expirevar:ip.blocked=5,setvar:!ip.gone,expirevar:ip.block=%{TX.nothing}"`)
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "expirevar names a variable that no rule sets") || !strings.Contains(log.String(), "IP:blocked") {
		t.Errorf("no warning about the wrong variable: %s", log.String())
	}
	if strings.Contains(log.String(), "IP:gone") {
		t.Errorf("a warning about a variable that is only removed: %s", log.String())
	}
	log.Reset()
	// A client can't fill the log: each request fails several times.
	for range 1000 {
		send(waf, call{ip: client, agent: strings.Repeat("a", 2000), status: 200})
	}
	if got := strings.Count(log.String(), "\n"); got != 1 || !strings.Contains(log.String(), "changes_dropped=1 invalid_seconds=0") {
		t.Errorf("%d lines logged: %s", got, log.String())
	}

	// A full store is reported by the WAF that evicts, not again by the next one.
	store := persistence.NewMemoryStore(persistence.MemoryOptions{MaxBytes: 1 << 16})
	for i, want := range []int{1, 0} {
		log.Reset()
		waf, err := coraza.NewWAF(experimental.WAFConfigWithPersistence(coraza.NewWAFConfig(), store).
			WithDebugLogger(debuglog.Default().WithLevel(debuglog.LevelWarn).WithOutput(&log)).
			WithDirectives(guide(t, guideKey, guideRate)))
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			for n := range 1000 {
				_ = store.Set(persistence.ID{Collection: "IP", Key: fmt.Sprint(n)}, "x", "1", time.Hour)
			}
		}
		send(waf, call{ip: client, status: 200})
		if got := strings.Count(log.String(), "records_evicted="); got != want {
			t.Errorf("WAF %d reported evictions %d times, want %d: %s", i+1, got, want, log.String())
		}
	}
}

// TestPersistentTimeout checks that a time that is no number leaves the record's own
// time alone.
func TestPersistentTimeout(t *testing.T) {
	s := newStateful(t, 0, `
SecAction "id:1,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR}"
SecRule REQUEST_FILENAME "@streq /set" "id:2,phase:1,pass,nolog,setvar:ip.x=1,setvar:ip.timeout=7200"
SecRule REQUEST_FILENAME "@streq /unset" "id:3,phase:1,pass,nolog,setvar:ip.timeout=%{TX.nothing},setvar:ip.y=1"`)
	s.want(200, call{ip: client, uri: "/set", status: 200})
	s.want(200, call{ip: client, uri: "/unset", status: 200})
	s.sleep(2*time.Hour - 1)
	if got := s.ip(client, "x"); got != "1" {
		t.Errorf("x is %q before the timeout", got)
	}
	s.sleep(time.Second)
	if got := s.ip(client, "x"); got != "" {
		t.Errorf("x is %q after the timeout", got)
	}
}

// TestPersistentKeyIsNotLogged checks that a session cookie, which is the key of
// SESSION, stays out of the logs unless a rule names it.
func TestPersistentKeyIsNotLogged(t *testing.T) {
	const key = "secret-session"
	var log bytes.Buffer
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithDebugLogger(debuglog.Default().WithLevel(debuglog.LevelTrace).WithOutput(&log)).
		WithDirectives(`
SecAction "id:1,phase:1,pass,log,setsid:` + key + `,setuid:` + key + `,initcol:session=other,setvar:session.x=+1,expirevar:session.x=%{TX.nothing},setvar:session.long=%{ARGS.long}"
SecRule SESSION:x "@eq 1" "id:2,phase:1,pass,log"`))
	if err != nil {
		t.Fatal(err)
	}
	// The rules name the key when they are loaded.
	log.Reset()
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessURI("/?long="+strings.Repeat("a", 1000), "GET", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	tx.ProcessLogging()
	if dump := fmt.Sprint(tx); strings.Contains(dump, key) || !strings.Contains(dump, "SESSION: initialized") {
		t.Errorf("the dump of the transaction has the key, or not the collection: %s", dump)
	}
	for _, line := range strings.Split(log.String(), "\n") {
		if strings.Contains(line, key) {
			t.Errorf("logged: %s", line)
		}
	}
}

// TestPersistentPublicRules runs unmodified rule sets that were written for
// ModSecurity.
func TestPersistentPublicRules(t *testing.T) {
	setup := `SecAction "id:1,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR},setvar:tx.real_ip=%{REMOTE_ADDR},setvar:tx.executing_paranoia_level=1,\
		setvar:tx.dos_burst_time_slice=60,setvar:tx.dos_counter_threshold=100,setvar:tx.dos_block_timeout=600,\
		setvar:'tx.static_extensions=/.jpg/ /.css/',\
		setvar:tx.brute_force_protected_urls=#/login#,setvar:tx.brute_force_burst_time_slice=60,\
		setvar:tx.brute_force_counter_threshold=10,setvar:tx.brute_force_block_timeout=300"
		SecDefaultAction "phase:1,deny,status:403,log"
		SecDefaultAction "phase:2,deny,status:403,log"
		Include `
	tests := []struct {
		file string
		uri  string
		// passes is how many requests pass before the client is blocked for timeout.
		passes  int
		timeout time.Duration
		// static is a request that never counts.
		static string
	}{
		// 100 requests are a burst, two bursts within 60 seconds block.
		{"dos-protection-modsecurity-v2.conf", "/", 200, 600 * time.Second, "/a.css"},
		// 11 requests are a burst, two bursts block.
		{"crs-2.2.9-brute-force.conf", "/login", 22, 300 * time.Second, "/other"},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			s := newStateful(t, 0, setup+tc.file)
			c := call{ip: client, uri: tc.uri, status: 200}
			for range 500 {
				s.want(200, call{ip: client, uri: tc.static, status: 200})
			}
			for i := range tc.passes {
				if got := s.do(c); got != 200 {
					t.Fatalf("request %d: status %d", i+1, got)
				}
			}
			for range 5 {
				s.want(403, c)
			}
			s.want(200, call{ip: client2, uri: tc.uri, status: 200})
			s.sleep(tc.timeout - 1)
			s.want(403, c)
			s.sleep(1)
			s.want(200, c)
		})
	}
	// This one compares timestamps with TIME_EPOCH instead of using expirevar, so
	// the end of its block can't be tested with the clock of the store.
	t.Run("dos-protection-modsecurity-v3.conf", func(t *testing.T) {
		s := newStateful(t, 0, setup+"dos-protection-modsecurity-v3.conf")
		c := call{ip: client, uri: "/", status: 200}
		for i := range 200 {
			if got := s.do(c); got != 200 {
				t.Fatalf("request %d: status %d", i+1, got)
			}
		}
		s.want(403, c)
		id := persistence.ID{Collection: "IP", Key: client}
		if err := s.store.Set(id, "dos_block_expire_timestamp", "1", time.Hour); err != nil {
			t.Fatal(err)
		}
		s.want(200, c)
	})
}

// BenchmarkPersistentCounter compares a request limit in IP with the same rules on
// TX, which has no state. Goroutines share one client or have one each.
func BenchmarkPersistentCounter(b *testing.B) {
	rules := guide(b, guideKey, guideRate)
	// Requests that are let pass, as those of most clients
	rules = strings.Replace(rules, `"@gt 300"`, `"@gt 1000000000"`, 1)
	for name, r := range map[string]string{
		"none": `SecAction "id:1,phase:1,pass,nolog"`,
		"tx": strings.NewReplacer("&IP:__expire_requests", "&TX:none", "expirevar:ip.requests=60", "setvar:tx.none=1",
			"IP:", "TX:", "ip.", "tx.", ",expirevar:ip.rate_block=60", "", "initcol:ip=%{MATCHED_VAR}", "setvar:tx.key=%{MATCHED_VAR}").Replace(rules),
		"ip": rules,
	} {
		for _, goroutines := range []int{1, 8, 32} {
			for _, clients := range []int{1, 32} {
				if clients > 1 && (name != "ip" || goroutines == 1) {
					continue
				}
				b.Run(fmt.Sprintf("%s/goroutines=%d/clients=%d", name, goroutines, clients), func(b *testing.B) {
					waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(r))
					if err != nil {
						b.Fatal(err)
					}
					b.ReportAllocs()
					var wg sync.WaitGroup
					for g := range goroutines {
						wg.Add(1)
						go func() {
							defer wg.Done()
							c := call{ip: fmt.Sprintf("192.0.2.%d", g%clients+1), status: 200}
							for range b.N / goroutines {
								send(waf, c)
							}
						}()
					}
					wg.Wait()
				})
			}
		}
	}
}
