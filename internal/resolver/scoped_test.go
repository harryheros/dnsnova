package resolver

import (
	"bytes"
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/harryheros/dnsnova/internal/config"
	m "github.com/harryheros/dnsnova/internal/dnsmsg"
	"github.com/harryheros/dnsnova/internal/dnstest"
	"github.com/harryheros/dnsnova/internal/stats"
)

func TestScopedGroup(t *testing.T) {
	gs := NewGroups()
	g := &Group{Name: "link"}
	gs.Add(netip.MustParsePrefix("fe80::/10"), g)
	gs.Add(netip.MustParsePrefix("::/0"), &Group{Name: "fallback"})
	if gs.find(netip.MustParseAddr("fe80::2%lan")) != g {
		t.Fatal("zoned address missed its most specific group")
	}

	gBr0 := &Group{Name: "trusted"}
	gBr1 := &Group{Name: "guest", NoLocal: true}
	gs.AddLink("br0", gBr0)
	gs.AddLink("br1", gBr1)
	if gs.find(netip.MustParseAddr("fe80::2%br0")) != gBr0 {
		t.Fatal("br0 link-local did not match link=br0 group")
	}
	if gs.find(netip.MustParseAddr("fe80::2%br1")) != gBr1 {
		t.Fatal("br1 link-local did not match link=br1 group")
	}
	if gs.find(netip.MustParseAddr("fe80::2%br9")) != g {
		t.Fatal("unlisted interface did not fall back to fe80::/10 group")
	}
}

type countExchanger struct {
	calls atomic.Int32
}

func (e *countExchanger) Exchange(_ context.Context, msg []byte) ([]byte, error) {
	e.calls.Add(1)
	q, _, _ := m.ParseQuery(msg)
	return m.Answer(msg, q, 60, []byte{198, 51, 100, 1}), nil
}

func TestLocalDomainsAndSingleLabel(t *testing.T) {
	up := &countExchanger{}
	fwdUp := &countExchanger{}
	recs, err := config.ParseLocalRecords([]string{
		"nas.lan 192.168.1.5",
		"nas 192.168.1.5",
	})
	if err != nil {
		t.Fatal(err)
	}
	gs := NewGroups()
	gs.AddLink("br0", &Group{Name: "trusted"})
	gs.AddLink("br1", &Group{Name: "guest", NoLocal: true})

	fwd := NewForwards("ad.lan")
	fwd.Add("ad.lan", fwdUp)

	r := New(Settings{
		UDPMaxSize:       1232,
		Local:            NewLocalNames(recs),
		LocalDomains:     LocalDomainsSet([]string{"lan", "home.arpa"}),
		BlockSingleLabel: true,
		Groups:           gs,
		Forward:          fwd,
	}, up, stats.New())

	trusted := Opts{Client: netip.MustParseAddr("fe80::2%br0"), UDP: true}
	guest := Opts{Client: netip.MustParseAddr("fe80::2%br1"), UDP: true}

	// Unknown names under local.domains (all types) and unknown single-label
	// host lookups (A, AAAA, HTTPS, SVCB) must return NXDOMAIN locally without
	// touching upstream (for both trusted and guest).
	for _, name := range []string{"missing.lan", "sub.missing.lan", "lan", "box.home.arpa"} {
		for _, o := range []Opts{trusted, guest} {
			res := r.ResolveOpts(dnstest.Query(1, name, m.TypeA, true, false), o)
			got := dnstest.Parse(t, res.Resp)
			if got.Rcode != m.RcodeNXDomain || got.AN != 0 {
				t.Fatalf("%s (%s): got rcode=%d an=%d, want NXDOMAIN", name, o.Client, got.Rcode, got.AN)
			}
			if res.Source != stats.SourceLocal {
				t.Fatalf("%s (%s): source=%d, want SourceLocal", name, o.Client, res.Source)
			}
		}
	}
	for _, qt := range []uint16{m.TypeA, m.TypeAAAA, m.TypeHTTPS, m.TypeSVCB} {
		for _, o := range []Opts{trusted, guest} {
			res := r.ResolveOpts(dnstest.Query(1, "printer", qt, true, false), o)
			got := dnstest.Parse(t, res.Resp)
			if got.Rcode != m.RcodeNXDomain || got.AN != 0 {
				t.Fatalf("printer type %d (%s): got rcode=%d an=%d, want NXDOMAIN", qt, o.Client, got.Rcode, got.AN)
			}
			if res.Source != stats.SourceLocal {
				t.Fatalf("printer type %d (%s): source=%d, want SourceLocal", qt, o.Client, res.Source)
			}
		}
	}
	if up.calls.Load() != 0 {
		t.Fatalf("local-only names leaked to upstream: %d calls", up.calls.Load())
	}

	// Single-label infrastructure queries (DS, DNSKEY, NS, SOA for TLDs) must
	// still go upstream when block_single_label is enabled.
	const (
		typeDS     = 43
		typeDNSKEY = 48
	)
	for _, qt := range []uint16{typeDS, typeDNSKEY, m.TypeNS, m.TypeSOA} {
		before := up.calls.Load()
		res := r.ResolveOpts(dnstest.Query(1, "com", qt, true, false), trusted)
		if got := dnstest.Parse(t, res.Resp); got.Rcode != m.RcodeNoError {
			t.Fatalf("com type %d: got rcode=%d, want NOERROR from upstream", qt, got.Rcode)
		}
		if up.calls.Load() != before+1 {
			t.Fatalf("com type %d did not go upstream", qt)
		}
	}
	up.calls.Store(0)

	// Existing local records still answer for trusted and return NXDOMAIN for guest.
	for _, name := range []string{"nas.lan", "nas"} {
		resT := r.ResolveOpts(dnstest.Query(1, name, m.TypeA, true, false), trusted)
		if got := dnstest.Parse(t, resT.Resp); got.Rcode != m.RcodeNoError || got.AN != 1 {
			t.Fatalf("trusted %s: got rcode=%d an=%d", name, got.Rcode, got.AN)
		}
		resG := r.ResolveOpts(dnstest.Query(1, name, m.TypeA, true, false), guest)
		if got := dnstest.Parse(t, resG.Resp); got.Rcode != m.RcodeNXDomain || got.AN != 0 {
			t.Fatalf("guest %s: got rcode=%d an=%d", name, got.Rcode, got.AN)
		}
	}

	// localhost is still answered with 127.0.0.1 even with BlockSingleLabel on.
	resLoc := r.ResolveOpts(dnstest.Query(1, "localhost", m.TypeA, true, false), trusted)
	if got := dnstest.Parse(t, resLoc.Resp); got.Rcode != m.RcodeNoError || got.AN != 1 {
		t.Fatalf("localhost: got rcode=%d an=%d", got.Rcode, got.AN)
	}

	// local.forward takes precedence over local.domains.
	resFwd := r.ResolveOpts(dnstest.Query(1, "dc1.ad.lan", m.TypeA, true, false), trusted)
	if got := dnstest.Parse(t, resFwd.Resp); got.Rcode != m.RcodeNoError || got.AN != 1 {
		t.Fatalf("dc1.ad.lan: got rcode=%d an=%d", got.Rcode, got.AN)
	}
	if fwdUp.calls.Load() != 1 || up.calls.Load() != 0 {
		t.Fatalf("forward=%d upstream=%d, want 1 and 0", fwdUp.calls.Load(), up.calls.Load())
	}

	// Root query (".") and normal public domains still go upstream.
	resRoot := r.ResolveOpts(dnstest.Query(1, ".", m.TypeNS, true, false), trusted)
	if got := dnstest.Parse(t, resRoot.Resp); got.Rcode != m.RcodeNoError {
		t.Fatalf("root query blocked: rcode=%d", got.Rcode)
	}
	resPub := r.ResolveOpts(dnstest.Query(1, "example.com", m.TypeA, true, false), trusted)
	if got := dnstest.Parse(t, resPub.Resp); got.Rcode != m.RcodeNoError || got.AN != 1 {
		t.Fatalf("example.com: got rcode=%d an=%d", got.Rcode, got.AN)
	}
	if up.calls.Load() != 2 {
		t.Fatalf("upstream calls = %d, want 2", up.calls.Load())
	}
}

// DN25-05: querying any record type (including PTR) for an existing forward
// local name must stay local (NODATA for trusted, NXDOMAIN for nolocal guest)
// and never leak upstream.
func TestLocalRecordPTRDoesNotLeakUpstream(t *testing.T) {
	up := &countExchanger{}
	recs, err := config.ParseLocalRecords([]string{"nas.example 192.168.1.5"})
	if err != nil {
		t.Fatal(err)
	}
	gs := NewGroups()
	gs.AddLink("br0", &Group{Name: "trusted"})
	gs.AddLink("br1", &Group{Name: "guest", NoLocal: true})

	r := New(Settings{
		UDPMaxSize: 1232,
		Local:      NewLocalNames(recs),
		Groups:     gs,
	}, up, stats.New())

	trusted := Opts{Client: netip.MustParseAddr("fe80::2%br0"), UDP: true}
	guest := Opts{Client: netip.MustParseAddr("fe80::2%br1"), UDP: true}

	for _, qt := range []uint16{m.TypeA, m.TypeAAAA, m.TypePTR, typeTXT} {
		resT := r.ResolveOpts(dnstest.Query(1, "nas.example", qt, true, false), trusted)
		gotT := dnstest.Parse(t, resT.Resp)
		wantAN := 0
		if qt == m.TypeA {
			wantAN = 1
		}
		if gotT.Rcode != m.RcodeNoError || gotT.AN != wantAN {
			t.Fatalf("trusted type %d: rcode=%d an=%d", qt, gotT.Rcode, gotT.AN)
		}
		resG := r.ResolveOpts(dnstest.Query(1, "nas.example", qt, true, false), guest)
		gotG := dnstest.Parse(t, resG.Resp)
		if gotG.Rcode != m.RcodeNXDomain || gotG.AN != 0 {
			t.Fatalf("guest type %d: rcode=%d an=%d", qt, gotG.Rcode, gotG.AN)
		}
	}
	if up.calls.Load() != 0 {
		t.Fatalf("local name leaked to upstream: %d calls", up.calls.Load())
	}
}

type ttlExchanger struct {
	ttl   uint32
	calls *atomic.Int32
}

func (e ttlExchanger) Exchange(_ context.Context, msg []byte) ([]byte, error) {
	if e.calls != nil {
		e.calls.Add(1)
	}
	q, _, _ := m.ParseQuery(msg)
	return m.Answer(msg, q, e.ttl, []byte{198, 51, 100, 9}), nil
}

// DN25-03 & DN25-09: once Apply publishes new settings with a changed Source,
// reads must never observe entries from the previous generation even while
// cache.drop is still blocked on another shard, AND a valid new-generation
// entry fetched during publication must survive the remainder of cache.drop.
func TestCacheNotReadAcrossGenerationDuringDrop(t *testing.T) {
	var callsB atomic.Int32
	r := New(Settings{
		CacheSize:  256,
		MaxTTL:     3600,
		UDPMaxSize: 1232,
		Source:     "upstream A",
	}, ttlExchanger{ttl: 300}, stats.New())

	q := dnstest.Query(1, "switch.example", m.TypeA, true, false)
	pq, _, _ := m.ParseQuery(q)
	key := pq.CacheKey()
	keyShard := int(fnv32(key) & 255)
	if keyShard == 0 {
		q = dnstest.Query(1, "switch2.example", m.TypeA, true, false)
		pq, _, _ = m.ParseQuery(q)
		key = pq.CacheKey()
		keyShard = int(fnv32(key) & 255)
	}
	if keyShard == 0 {
		t.Fatal("unexpected shard 0 collision")
	}

	res1 := r.Resolve(q, true)
	if got := dnstest.Parse(t, res1.Resp); len(got.TTLs) != 1 || got.TTLs[0] != 300 {
		t.Fatalf("before switch: ttls=%v", got.TTLs)
	}

	// Lock shard 0 so r.cache.drop stalls before reaching keyShard.
	r.cache.shards[0].mu.Lock()
	done := make(chan struct{})
	go func() {
		r.Apply(Settings{
			CacheSize:  256,
			MaxTTL:     3600,
			UDPMaxSize: 1232,
			Source:     "upstream B",
		}, ttlExchanger{ttl: 42, calls: &callsB})
		close(done)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for r.set.Load().Source != "upstream B" {
		if time.Now().After(deadline) {
			r.cache.shards[0].mu.Unlock()
			t.Fatal("timed out waiting for new settings to publish")
		}
		time.Sleep(time.Millisecond)
	}

	// DN25-03: read under B during publication must miss A and fetch B (TTL 42).
	res2 := r.Resolve(q, true)
	r.cache.shards[0].mu.Unlock()
	<-done

	if got := dnstest.Parse(t, res2.Resp); len(got.TTLs) != 1 || got.TTLs[0] != 42 {
		t.Fatalf("during publication: got ttls=%v, want [42] (stale generation read)", got.TTLs)
	}
	if callsB.Load() != 1 {
		t.Fatalf("expected 1 upstream B fetch during publication, got %d", callsB.Load())
	}

	// DN25-09: the newly cached generation-B answer must survive cache.drop.
	res3 := r.Resolve(q, true)
	if got := dnstest.Parse(t, res3.Resp); len(got.TTLs) != 1 || got.TTLs[0] == 0 {
		t.Fatalf("after publication: got ttls=%v", got.TTLs)
	}
	if res3.Source != stats.SourceCache || callsB.Load() != 1 {
		t.Fatalf("new-generation entry was evicted by cache.drop: source=%d callsB=%d", res3.Source, callsB.Load())
	}
}

// DN25-08: an older settings snapshot must never consume entries stored by a
// newer incompatible generation, and a concurrent SaveCache captured under A
// must never persist entries cached under B with A's provenance.
func TestCacheSymmetricGenerationBoundsAndSaveProvenance(t *testing.T) {
	r := New(Settings{
		CacheSize:  256,
		MaxTTL:     3600,
		UDPMaxSize: 1232,
		Source:     "upstream A",
	}, ttlExchanger{ttl: 300}, stats.New())

	// Capture settings snapshot A before switching to B.
	snapA := r.set.Load()
	q := dnstest.Query(1, "provenance.example", m.TypeA, true, false)
	pq, _, _ := m.ParseQuery(q)
	key := pq.CacheKey()
	if int(fnv32(key)&255) == 0 {
		q = dnstest.Query(1, "provenance2.example", m.TypeA, true, false)
		pq, _, _ = m.ParseQuery(q)
		key = pq.CacheKey()
	}

	// Experiment A: switch to B, cache B's answer (gen=1), verify snapA (gen=0)
	// cannot read it via cache.lookup.
	r.Apply(Settings{
		CacheSize:  256,
		MaxTTL:     3600,
		UDPMaxSize: 1232,
		Source:     "upstream B",
	}, ttlExchanger{ttl: 42})
	resB := r.Resolve(q, true)
	if got := dnstest.Parse(t, resB.Resp); len(got.TTLs) != 1 || got.TTLs[0] != 42 {
		t.Fatalf("under B: ttls=%v", got.TTLs)
	}
	if got, _ := r.cache.lookup(key, nil, r.now(), snapA); got != nil {
		t.Fatalf("older snapshot A (gen=%d) read newer entry (gen=%d)", snapA.gen, got.gen)
	}

	// Experiment B: start SaveCache under A, pause it on shard 0, switch to B,
	// cache B's answer on another shard, let SaveCache finish, and load the
	// saved file into a fresh resolver configured with A: must contain 0 B entries.
	r2 := New(Settings{
		CacheSize:  256,
		MaxTTL:     3600,
		UDPMaxSize: 1232,
		Source:     "upstream A",
	}, ttlExchanger{ttl: 300}, stats.New())

	r2.cache.shards[0].mu.Lock()
	var buf bytes.Buffer
	saveDone := make(chan error, 1)
	go func() {
		_, err := r2.SaveCache(&buf)
		saveDone <- err
	}()
	// Give SaveCache a moment to capture settings A and block on shard 0.
	time.Sleep(10 * time.Millisecond)

	// Switch to B asynchronously (its cache.drop will also pause on shard 0,
	// while r2.set.Store publishes B immediately).
	applyDone := make(chan struct{})
	go func() {
		r2.Apply(Settings{
			CacheSize:  256,
			MaxTTL:     3600,
			UDPMaxSize: 1232,
			Source:     "upstream B",
		}, ttlExchanger{ttl: 42})
		close(applyDone)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for r2.set.Load().Source != "upstream B" {
		if time.Now().After(deadline) {
			r2.cache.shards[0].mu.Unlock()
			t.Fatal("timed out waiting for B")
		}
		time.Sleep(time.Millisecond)
	}

	// Populate B's answer on a non-zero shard while SaveCache (holding A) waits.
	r2.Resolve(q, true)
	r2.cache.shards[0].mu.Unlock()
	if err := <-saveDone; err != nil {
		t.Fatalf("SaveCache: %v", err)
	}
	<-applyDone

	// Load the saved file into a fresh resolver configured with A: must NOT load B's entry!
	rFreshA := New(Settings{
		CacheSize:  256,
		MaxTTL:     3600,
		UDPMaxSize: 1232,
		Source:     "upstream A",
	}, ttlExchanger{ttl: 300}, stats.New())
	n, err := rFreshA.LoadCache(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("LoadCache: %v", err)
	}
	if n != 0 {
		t.Fatalf("provenance contamination: loaded %d entries from B into resolver A", n)
	}
}
