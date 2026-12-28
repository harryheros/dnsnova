package server

// What a change of the settings does to answers already cached, to lookups
// under way, and to what is on disk.

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/harryheros/dnsnova/internal/config"
	m "github.com/harryheros/dnsnova/internal/dnsmsg"
	"github.com/harryheros/dnsnova/internal/dnstest"
)

// askTTL asks the server for name's address and returns the answer's TTL.
func askTTL(t *testing.T, s *Server, name string) uint32 {
	t.Helper()
	udp, _, _, _ := s.Addrs()
	resp, err := udpAsk(t, udp[0], dnstest.Query(1, name, m.TypeA, false, false), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	p := dnstest.Parse(t, resp)
	if p.AN != 1 {
		t.Fatalf("%s: %+v", name, p)
	}
	return p.TTLs[0]
}

// logged returns the messages logged so far that contain text.
func logged(s *Server, text string) []string {
	var out []string
	for _, e := range s.EventLog.Recent(200) {
		if strings.Contains(e.Msg, text) {
			out = append(out, e.Msg)
		}
	}
	return out
}

func edit(t *testing.T, path, old, new string) {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), old) {
		t.Fatalf("%q is not in the configuration", old)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(src), old, new, 1)), 0o640); err != nil {
		t.Fatal(err)
	}
}

// Another upstream may answer otherwise (it filters, or no longer does):
// the old one's answers go with it. Every other change keeps them.
func TestUpstreamChangeClearsCache(t *testing.T) {
	s, a, path := start(t, "")
	b := dnstest.Serve(t)
	b.SetTTL(42)
	if ttl := askTTL(t, s, "x.test"); ttl != 300 {
		t.Fatalf("first: TTL %d", ttl)
	}
	edit(t, path, `timeout = "2s"`, `timeout = "3s"`)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if askTTL(t, s, "x.test"); a.Count("x.test.") != 1 {
		t.Fatal("another timeout emptied the cache")
	}
	edit(t, path, a.Addr, b.Addr)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if ttl := askTTL(t, s, "x.test"); ttl != 42 {
		t.Fatalf("after the change: TTL %d, the old upstream's answer", ttl)
	}
}

// The same when the upstream was changed while DNSNova was stopped.
func TestUpstreamChangeWhileStopped(t *testing.T) {
	s, a, path := start(t, "\n[cache]\npersist = \"on\"\n")
	b := dnstest.Serve(t)
	b.SetTTL(42)
	askTTL(t, s, "x.test")
	s.Shutdown()
	edit(t, path, a.Addr, b.Addr)
	s2 := newServer(t, path)
	if err := s2.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s2.Shutdown)
	if ttl := askTTL(t, s2, "x.test"); ttl != 42 {
		t.Fatalf("after the restart: TTL %d, the old upstream's answer", ttl)
	}
}

// A lookup still with the old upstream when it is replaced is answered,
// and its answer kept for no one.
func TestUpstreamChangeDuringLookup(t *testing.T) {
	s, a, path := start(t, "")
	b := dnstest.Serve(t)
	b.SetTTL(42)
	a.SetDelay(1200 * time.Millisecond)
	first := make(chan uint32, 1)
	go func() { first <- askTTL(t, s, "x.test") }()
	eventually(t, "the old upstream asked", func() bool { return a.Count("x.test.") == 1 })
	edit(t, path, a.Addr, b.Addr)
	begin := time.Now()
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	// and nobody waits for the old one meanwhile
	if ttl := askTTL(t, s, "x.test"); ttl != 42 {
		t.Fatalf("right after the change: TTL %d", ttl)
	}
	if d := time.Since(begin); d > 900*time.Millisecond {
		t.Fatalf("the change held queries up for %v", d)
	}
	if ttl := <-first; ttl != 300 {
		t.Fatalf("the lookup under way: TTL %d", ttl)
	}
	if ttl := askTTL(t, s, "x.test"); ttl > 42 {
		t.Fatalf("later: TTL %d, the old upstream's answer was kept", ttl)
	}
}

// A reload reads the file and applies it in one go: a change made in the
// web interface meanwhile, tried and taken back, is not picked up halfway.
func TestReloadWaitsForAdminChange(t *testing.T) {
	s, _, path := start(t, "")
	good, _ := os.ReadFile(path)
	s.applyMu.Lock() // as ApplyConfig holds it
	edit(t, path, `timeout = "2s"`, `timeout = "9s"`)
	done := make(chan error, 1)
	go func() { done <- s.Reload() }()
	time.Sleep(200 * time.Millisecond)
	os.WriteFile(path, good, 0o640) // refused: the file is as before
	s.applyMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if d := s.state.Load().cfg.Upstream.Timeout; d != 2*time.Second {
		t.Fatalf("running with a timeout of %v, from a change that was taken back", d)
	}
}

// A file that cannot be used is reported once, not at every look at it,
// and again when it changed and still cannot.
func TestBrokenFileReportedOnce(t *testing.T) {
	s, _, path := start(t, "")
	good, _ := os.ReadFile(path)
	const msg = "configuration file changed but was not applied"
	write := func(src string) { // in one go: the file is looked at all the time
		t.Helper()
		if err := os.WriteFile(path+".new", []byte(src), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
	}
	write("[server]\nmode = \"oops\"\n")
	go s.WatchConfig(10 * time.Millisecond)
	eventually(t, "reported", func() bool { return len(logged(s, msg)) > 0 })
	time.Sleep(200 * time.Millisecond)
	if n := len(logged(s, msg)); n != 1 {
		t.Fatalf("reported %d times", n)
	}
	write("[server]\nmode = \"oops again\"\n")
	eventually(t, "reported again", func() bool { return len(logged(s, msg)) == 2 })
	write(strings.Replace(string(good), `"2s"`, `"4s"`, 1))
	eventually(t, "a good file applied", func() bool { return s.state.Load().cfg.Upstream.Timeout == 4*time.Second })
}

// A save that waited while cache.persist was turned off does not bring the
// file back.
func TestCacheNotSavedAfterPersistOff(t *testing.T) {
	s, _, path := start(t, "\n[cache]\npersist = \"on\"\n")
	askTTL(t, s, "x.test")
	cacheSaveMu.Lock()
	saved := make(chan error, 1)
	go func() { saved <- s.saveCache() }()
	time.Sleep(50 * time.Millisecond)
	edit(t, path, `persist = "on"`, `persist = "off"`)
	snap, err := s.Store.Load()
	if err != nil {
		t.Fatal(err)
	}
	st, err := s.buildState(snap.Config)
	if err != nil {
		t.Fatal(err)
	}
	s.state.Store(st) // as Apply does; it then removes the file
	cacheSaveMu.Unlock()
	if err := <-saved; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(path), cacheFile)); !os.IsNotExist(err) {
		t.Fatal("names looked up were written to disk after cache.persist was turned off")
	}
}

// A saved cache that cannot be removed is said so.
func TestCacheFileNotRemovedIsReported(t *testing.T) {
	s, _, path := start(t, "\n[cache]\npersist = \"on\"\n")
	// (a directory with something in it, which root cannot remove either)
	if err := os.MkdirAll(filepath.Join(filepath.Dir(path), serversFile, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	edit(t, path, `persist = "on"`, `persist = "off"`)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if len(logged(s, "not removed")) == 0 {
		t.Fatal("nothing said about the file left on disk")
	}
}

// What makes another source of answers, and what does not.
func TestAnswerSource(t *testing.T) {
	base := func() *config.Config {
		c := config.Defaults()
		c.Upstream.Primary, c.Upstream.Fallback = []string{"udp://192.0.2.1", "tls://192.0.2.2"}, []string{"udp://192.0.2.3"}
		return c
	}
	recursion := func() *config.Config {
		c := base()
		c.Recursion.Enabled, c.Recursion.Fallback, c.Recursion.DNSSEC = true, false, true
		return c
	}
	for _, tc := range []struct {
		name  string
		from  func() *config.Config
		edit  func(*config.Config)
		other bool
	}{
		{"another upstream", base, func(c *config.Config) { c.Upstream.Primary[0] = "udp://192.0.2.9" }, true},
		{"one fewer", base, func(c *config.Config) { c.Upstream.Fallback = nil }, true},
		{"another order", base, func(c *config.Config) { slices.Reverse(c.Upstream.Primary) }, false},
		{"a fallback made primary", base, func(c *config.Config) {
			c.Upstream.Primary, c.Upstream.Fallback = append(c.Upstream.Primary, c.Upstream.Fallback...), nil
		}, false},
		{"how they are asked", base, func(c *config.Config) { c.Upstream.Parallel, c.Upstream.Timeout = 1, time.Second }, false},
		{"recursion on", base, func(c *config.Config) { c.Recursion.Enabled = true }, true},
		{"recursion's settings while it is off", base, func(c *config.Config) { c.Recursion.DNSSEC = !c.Recursion.DNSSEC }, false},
		{"validation off", recursion, func(c *config.Config) { c.Recursion.DNSSEC = false }, true},
		{"a negative trust anchor", recursion, func(c *config.Config) { c.Recursion.NegativeTrustAnchors = []string{"broken.example"} }, true},
		{"another root", recursion, func(c *config.Config) { c.Recursion.RootHints = []string{"192.0.2.53"} }, true},
		{"fallback on", recursion, func(c *config.Config) { c.Recursion.Fallback = true }, true},
		{"upstreams not in use", recursion, func(c *config.Config) { c.Upstream.Primary = nil }, false},
		{"how the recursion asks", recursion, func(c *config.Config) { c.Recursion.QNameMinimisation = !c.Recursion.QNameMinimisation }, false},
	} {
		c := tc.from()
		before := answerSource(c)
		tc.edit(c)
		if got := answerSource(c) != before; got != tc.other {
			t.Errorf("%s: another source %v, want %v", tc.name, got, tc.other)
		}
	}
}

// The upstreams a change replaced stay open for as long as a query may
// still wait for them.
func TestOldUpstreamsOutliveTheirQueries(t *testing.T) {
	for _, recursion := range []bool{false, true} {
		for _, d := range []time.Duration{100 * time.Millisecond, 3 * time.Second, 30 * time.Second} {
			c := config.Defaults()
			c.Upstream.Timeout, c.Recursion.Enabled = d, recursion
			if drainFor(c) <= timeout(c) || drainFor(c) < 10*time.Second {
				t.Errorf("timeout %v, recursion %v: closed after %v", timeout(c), recursion, drainFor(c))
			}
		}
	}
}

// A save cut short (a crash, a power cut) leaves a temporary file with
// names in it: it goes with the cache, and with the next save.
func TestUnfinishedSavesAreRemoved(t *testing.T) {
	s, _, path := start(t, "\n[cache]\npersist = \"on\"\n")
	dir := filepath.Dir(path)
	leave := func() []string {
		left := []string{filepath.Join(dir, ".cache.bin.tmp-123"), filepath.Join(dir, ".locality-zones.bin.tmp-9")}
		for _, f := range left {
			if err := os.WriteFile(f, []byte("names"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return left
	}
	gone := func(when string, files []string) {
		t.Helper()
		for _, f := range files {
			if _, err := os.Stat(f); !os.IsNotExist(err) {
				t.Errorf("%s: %s is still there", when, filepath.Base(f))
			}
		}
	}
	left := leave()
	if err := s.saveCache(); err != nil {
		t.Fatal(err)
	}
	gone("saved again", left)
	left = leave()
	if err := s.ClearCache(); err != nil {
		t.Fatal(err)
	}
	gone("cleared", left)
	left = leave()
	edit(t, path, `persist = "on"`, `persist = "off"`)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	gone("turned off", left)
}

// Clearing the cache says so when the saved copy could not be removed.
func TestClearCacheReportsFileLeft(t *testing.T) {
	s, _, path := start(t, "\n[cache]\npersist = \"on\"\n")
	askTTL(t, s, "x.test")
	if err := os.MkdirAll(filepath.Join(filepath.Dir(path), cacheFile, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearCache(); err == nil || !strings.Contains(err.Error(), "could not be removed") {
		t.Fatalf("%v", err)
	}
	if pos, neg := s.Cache(); pos+neg != 0 {
		t.Fatal("and the cache was not cleared")
	}
}

// As TestCacheNotSavedAfterPersistOff, for newly observed domains.
func TestNODNotSavedAfterOff(t *testing.T) {
	s, _, path := start(t, "\n[nod]\nenabled = true\n")
	s.nodMu.Lock()
	done := make(chan struct{})
	go func() { s.nodTick(); close(done) }()
	time.Sleep(50 * time.Millisecond)
	s.nod.Store(nil) // as applyNOD does; it then removes the file
	s.nodMu.Unlock()
	<-done
	if _, err := os.Stat(filepath.Join(filepath.Dir(path), nodFile)); !os.IsNotExist(err) {
		t.Fatal("saved after it was turned off")
	}
}
