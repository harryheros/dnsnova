package recursor

// What is forgotten stays forgotten: a lookup under way when the caches
// are cleared, or when what is trusted changes, puts nothing back.

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
)

// holdAt makes the first question to one of at wait until release is closed.
func holdAt(r *Recursor, at ...netip.Addr) (held, release chan struct{}) {
	held, release = make(chan struct{}), make(chan struct{})
	inner := r.send
	var first atomic.Bool
	r.send = func(ctx context.Context, a netip.AddrPort, q []byte, tcp bool) ([]byte, error) {
		for _, x := range at {
			if a.Addr() == x && first.CompareAndSwap(false, true) {
				close(held)
				<-release
			}
		}
		return inner(ctx, a, q, tcp)
	}
	return held, release
}

// rcodeOf asks r, and says how it went.
func rcodeOf(r *Recursor, name string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	q := buildQuery(9, dotted(name), m.TypeA, true, nil)
	q[2] |= 1 // RD
	resp, err := r.Exchange(ctx, q)
	if err != nil {
		return err.Error()
	}
	return m.RcodeString(int(resp[3] & 0xF))
}

func TestClearCacheDuringLookup(t *testing.T) {
	r := newTest(t, world(), true)
	held, release := holdAt(r, exA, ex2A)
	got := make(chan []string, 1)
	go func() { got <- addrs(ask(t, r, "www.example.com.", m.TypeA)) }()
	<-held
	r.ClearCache()
	close(release)
	if a := <-got; len(a) != 1 || a[0] != "198.51.100.1" {
		t.Fatalf("the client got %v", a)
	}
	if sets, negs, keys, delegs, _ := r.CacheSizes(); sets+negs+keys+delegs+r.nocuts.len() != 0 {
		t.Fatalf("put back after the cache was cleared: %d RRsets, %d negative answers, %d keys, %d delegations, %d names", sets, negs, keys, delegs, r.nocuts.len())
	}
	// the next lookup is remembered as ever
	ask(t, r, "www.example.com.", m.TypeA)
	if sets, _, _, delegs, _ := r.CacheSizes(); sets == 0 || delegs == 0 {
		t.Fatal("nothing is cached any more")
	}
}

// Nor is its client told that the name cannot be resolved: a signed name's
// lookup lost its way in some of these, and ended in SERVFAIL.
func TestClearCacheDuringSignedLookup(t *testing.T) {
	for range 100 {
		r, n := newSignedTest(t)
		held, release := holdAt(r, n.serversOf("ed.com.")...)
		got := make(chan string, 1)
		go func() { got <- rcodeOf(r, "www.ed.com.") }()
		<-held
		r.ClearCache()
		close(release)
		if rc := <-got; rc != "NOERROR" {
			t.Fatal(rc)
		}
	}
}

// serversOf returns the addresses of the servers of a zone in the fixture.
func (n *signedNet) serversOf(zone string) []netip.Addr {
	var out []netip.Addr
	for a, zones := range n.byAddr {
		if slices.Contains(zones, dotted(zone)) {
			out = append(out, a)
		}
	}
	return out
}

// A negative trust anchor is removed while a name under it is looked up:
// its answer, taken without validation, is not what the next client gets.
func TestTrustChangeDuringLookup(t *testing.T) {
	for _, meanwhile := range []bool{false, true} { // another client asks before that lookup is done
		t.Run(fmt.Sprintf("asked meanwhile %v", meanwhile), func(t *testing.T) { trustChange(t, meanwhile) })
	}
}

func trustChange(t *testing.T, meanwhile bool) {
	r, n := newSignedTest(t, "badsig.com")
	held, release := holdAt(r, n.serversOf("badsig.com.")...)
	first := make(chan string, 1)
	go func() { first <- rcodeOf(r, "www.badsig.com.") }()
	<-held
	c := *r.cfg.Load()
	c.NTAs = nil
	changed := make(chan struct{})
	go func() { r.SetConfig(c); close(changed) }()
	select {
	case <-changed:
	case <-time.After(2 * time.Second):
		t.Error("the change waits for the lookup")
	}
	if meanwhile { // and does not join the lookup from before
		second := make(chan string, 1)
		go func() { second <- rcodeOf(r, "www.badsig.com.") }()
		select {
		case rc := <-second:
			if rc != "SERVFAIL" {
				t.Errorf("asked right after the change: %s, want SERVFAIL", rc)
			}
		case <-time.After(2 * time.Second):
			t.Error("asked right after the change: waits for the lookup from before")
		}
	}
	close(release)
	if rc := <-first; rc != "SERVFAIL" && rc != "NOERROR" {
		t.Errorf("the client of the lookup under way: %s", rc)
	}
	if rc := rcodeOf(r, "www.badsig.com."); rc != "SERVFAIL" {
		t.Fatalf("later: %s, want SERVFAIL: the unvalidated answer was kept", rc)
	}
}

// A smaller cache.size is in force at once, not as others arrive.
func TestCachesShrinkAtOnce(t *testing.T) {
	r := newTest(t, world(), true)
	exp := time.Now().Add(time.Hour)
	for i := range 20000 {
		r.sets.set(tkey(string(rune(i)), uint16(i)), &cachedSet{}, exp)
	}
	c := *r.cfg.Load()
	c.CacheSize = 8000
	r.SetConfig(c)
	if n := r.sets.len(); n > 4000 || n < 3000 {
		t.Fatalf("size 8000: %d RRsets right after the change", n)
	}
}
