package resolver

// How long an answer may be kept: no longer than any record it rests on,
// nor than the settings in force allow.

import (
	"bytes"
	"context"
	"encoding/binary"
	"math/rand/v2"
	"testing"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
	"github.com/harryheros/dnsnova/internal/dnstest"
	"github.com/harryheros/dnsnova/internal/stats"
)

// aliasUp answers every question with a chain of CNAMEs (their TTLs in
// alias) that ends without an address: rcode, and an SOA whose TTL is soa.
type aliasUp struct {
	alias []uint32
	rcode uint16
	soa   uint32
	ad    bool
	asked int
}

func (u *aliasUp) Exchange(_ context.Context, req []byte) ([]byte, error) {
	u.asked++
	q, _, err := m.ParseQuery(req)
	if err != nil {
		return nil, err
	}
	flags := uint16(m.FlagQR|m.FlagRD|m.FlagRA) | u.rcode
	if u.ad {
		flags |= m.FlagAD
	}
	b := []byte{req[0], req[1], byte(flags >> 8), byte(flags), 0, 1, 0, byte(len(u.alias)), 0, 1, 0, 0}
	b = append(b, req[m.HeaderLen:q.QEnd]...)
	rr := func(owner []byte, typ uint16, ttl uint32, rdata []byte) {
		b = append(b, owner...)
		b = append(b, byte(typ>>8), byte(typ), 0, 1)
		b = binary.BigEndian.AppendUint32(b, ttl)
		b = binary.BigEndian.AppendUint16(b, uint16(len(rdata)))
		b = append(b, rdata...)
	}
	owner := []byte{0xC0, 0x0C}
	for i, ttl := range u.alias {
		target := dnstest.Wire(string(rune('a'+i)) + ".target.test")
		rr(owner, m.TypeCNAME, ttl, target)
		owner = target
	}
	rd := append(dnstest.Wire("ns.test"), dnstest.Wire("admin.test")...)
	for _, v := range []uint32{1, 3600, 600, 86400, u.soa} {
		rd = binary.BigEndian.AppendUint32(rd, v)
	}
	rr(dnstest.Wire("target.test"), m.TypeSOA, u.soa, rd)
	return b, nil
}

// "No such name" (or "no such records") at the end of an alias holds only
// while the alias does, and an alias to it no longer than it does.
func TestNegativeAnswerBehindAlias(t *testing.T) {
	for _, tc := range []struct {
		name  string
		up    aliasUp
		min   uint32
		until uint32 // seconds it may be kept; 0: not at all
	}{
		{"NXDOMAIN, short alias", aliasUp{alias: []uint32{5}, rcode: m.RcodeNXDomain, soa: 300}, 0, 5},
		{"NXDOMAIN, long alias", aliasUp{alias: []uint32{600}, rcode: m.RcodeNXDomain, soa: 300}, 0, 300},
		{"NXDOMAIN, the second alias is short", aliasUp{alias: []uint32{600, 7}, rcode: m.RcodeNXDomain, soa: 300}, 0, 7},
		{"NXDOMAIN, alias not to be kept", aliasUp{alias: []uint32{0}, rcode: m.RcodeNXDomain, soa: 300}, 0, 0},
		{"NXDOMAIN, validated", aliasUp{alias: []uint32{5}, rcode: m.RcodeNXDomain, soa: 300, ad: true}, 0, 5},
		{"no records, short alias", aliasUp{alias: []uint32{5}, soa: 300}, 0, 5},
		{"no records, long alias", aliasUp{alias: []uint32{600}, soa: 60}, 0, 60},
		{"no records, cache.min_ttl does not stretch it", aliasUp{alias: []uint32{600}, soa: 60}, 400, 60},
		{"no records, max_negative_ttl holds", aliasUp{alias: []uint32{86400}, soa: 86400}, 0, 3600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := settings()
			s.MinTTL, s.ServeStale, s.Prefetch = tc.min, 0, false
			r := New(s, &tc.up, stats.New())
			c := &clock{t: time.Now()}
			r.now = c.now
			ask := func() string { return r.Resolve(dnstest.Query(1, "www.test", m.TypeA, false, false), true).Status }
			ask()
			if tc.until == 0 {
				if st := ask(); st != "miss" {
					t.Fatalf("at once: %s", st)
				}
				return
			}
			c.add(time.Duration(tc.until-1) * time.Second)
			if st := ask(); st != "hit" {
				t.Fatalf("after %d s: %s", tc.until-1, st)
			}
			c.add(2 * time.Second)
			if st := ask(); st != "miss" {
				t.Fatalf("after %d s: %s", tc.until+1, st)
			}
		})
	}
}

// Lower limits hold for what is cached already; higher ones do not make
// it last longer.
func TestTTLLimitsApplyToCachedAnswers(t *testing.T) {
	for _, tc := range []struct {
		name       string
		ask        string
		before     func(*Settings)
		after      func(*Settings)
		want, stay string // asked again right after the change: the name, one that is not affected
	}{
		{name: "max_ttl", ask: "a.test", after: func(s *Settings) { s.MaxTTL = 5 }, want: "miss", stay: ""},
		{name: "max_negative_ttl", ask: "nx.test", after: func(s *Settings) { s.MaxNegTTL = 5 }, want: "miss", stay: "a.test"},
		{name: "min_ttl", ask: "a.test", before: func(s *Settings) { s.MinTTL = 3600 }, after: func(s *Settings) { s.MinTTL = 0 }, want: "miss", stay: "nx.test"},
		{name: "max_ttl still above", ask: "a.test", after: func(s *Settings) { s.MaxTTL = 3000 }, want: "hit"},
		{name: "raised", ask: "a.test", after: func(s *Settings) { s.MaxTTL, s.MaxNegTTL, s.MinTTL = 1<<30, 1<<30, 3600 }, want: "hit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _, c := newTest(t)
			s := settings()
			if tc.before != nil {
				tc.before(&s)
				r.SetSettings(s)
			}
			ask := func(name string) string { return r.Resolve(dnstest.Query(1, name, m.TypeA, false, false), true).Status }
			ask(tc.ask)
			if tc.stay != "" {
				ask(tc.stay)
			}
			c.add(10 * time.Second)
			tc.after(&s)
			r.SetSettings(s)
			if st := ask(tc.ask); st != tc.want {
				t.Fatalf("%s: %s, want %s", tc.ask, st, tc.want)
			}
			if tc.stay != "" {
				if st := ask(tc.stay); st != "hit" {
					t.Fatalf("%s, which the change does not concern: %s", tc.stay, st)
				}
			}
		})
	}
}

// fill caches n names.
func fill(t *testing.T, r *Resolver, n int) {
	t.Helper()
	for i := range n {
		r.Resolve(dnstest.Query(1, "n"+itoa(i)+".test", m.TypeA, false, false), true)
	}
}

func itoa(i int) string {
	var b []byte
	for {
		b = append([]byte{byte('0' + i%10)}, b...)
		if i /= 10; i == 0 {
			return string(b)
		}
	}
}

// A smaller cache is smaller at once, not when queries next need the room;
// size 0 holds nothing, also when it is turned on again.
func TestCacheShrinksAtOnce(t *testing.T) {
	r, _, _ := newTest(t)
	s := settings()
	s.UpstreamConcurrency, s.ZoneConcurrency = 0, 0
	r.SetSettings(s)
	fill(t, r, 5000)
	s.CacheSize = 512
	r.SetSettings(s)
	if pos, neg := r.CacheCounts(); pos+neg > 512 || pos+neg < 400 {
		t.Fatalf("%d entries right after cache.size = 512", pos+neg)
	}
	s.CacheSize = 0
	r.SetSettings(s)
	s.CacheSize = 512
	r.SetSettings(s)
	if pos, neg := r.CacheCounts(); pos+neg != 0 {
		t.Fatalf("%d entries kept through cache.size = 0", pos+neg)
	}
}

// Loading says how many entries are in the cache, not how many the file had.
func TestLoadCacheCountsWhatIsKept(t *testing.T) {
	r, _, c := newTest(t)
	s := settings()
	s.UpstreamConcurrency, s.ZoneConcurrency = 0, 0
	r.SetSettings(s)
	fill(t, r, 2000)
	var buf bytes.Buffer
	if n, err := r.SaveCache(&buf); n != 2000 || err != nil {
		t.Fatal(n, err)
	}
	for _, size := range []int{0, 256, 10000} {
		s.CacheSize = size
		r2, _ := restarted(c, s)
		n, err := r2.LoadCache(bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		if pos, neg := r2.CacheCounts(); n != pos+neg || size == 10000 && n != 2000 {
			t.Errorf("size %d: %d said to be loaded, %d in the cache", size, n, pos+neg)
		}
	}
}

// The counts shown are kept as entries come and go; whatever happens, they
// are what counting them all would give.
func TestCacheCountsStayRight(t *testing.T) {
	c := newCache(2000)
	rnd := rand.New(rand.NewPCG(1, 2))
	now := time.Now()
	check := func(step string) {
		t.Helper()
		pos, neg := 0, 0
		for i := range c.shards {
			for _, e := range c.shards[i].m {
				switch {
				case e.scopes != nil:
				case e.negative:
					neg++
				default:
					pos++
				}
			}
		}
		if p, n := c.counts(); p != pos || n != neg {
			t.Fatalf("%s: counted %d and %d, there are %d and %d", step, p, n, pos, neg)
		}
	}
	for round := range 20 {
		for range 3000 { // more than fit: some replace others, some evict them
			e := &entry{expire: now.Add(time.Duration(rnd.IntN(3600)) * time.Second), negative: rnd.IntN(3) == 0}
			if rnd.IntN(10) == 0 {
				e.scopes = new([2]uint64)
			}
			c.set(itoa(rnd.IntN(5000)), e, 0)
		}
		check("filled")
		c.sweep(now.Add(10*time.Minute), 0)
		check("swept")
		c.setSize([]int{500, 0, 2000, 100, 5000}[round%5])
		check("resized")
	}
	c.drop(func(*entry) bool { return true })
	check("cleared")
}

// What is dropped stays dropped: a lookup under way when the cache is
// cleared, or a limit lowered, adds nothing to it when it is done. Its
// client is answered, and one who asks meanwhile gets a lookup of its own.
func TestLookupUnderWayAddsNothingAfterDrop(t *testing.T) {
	lower := settings()
	lower.MaxTTL = 100
	for _, tc := range []struct {
		name string
		drop func(*Resolver)
	}{
		{"cleared", (*Resolver).ClearCache},
		{"max_ttl", func(r *Resolver) { r.SetSettings(lower) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := &slowUpstream{auth: dnstest.NewAuth(), asked: make(chan struct{}, 4), release: make(chan struct{})}
			r := New(settings(), up, stats.New())
			status := make(chan string, 2)
			ask := func() { status <- r.Resolve(dnstest.Query(1, "late.test", m.TypeA, false, false), true).Status }
			go ask()
			<-up.asked
			tc.drop(r)
			go ask()
			select {
			case <-up.asked:
			case <-time.After(2 * time.Second):
				t.Fatal("the second client joined the lookup from before")
			}
			up.release <- struct{}{}
			if st := <-status; st != "miss" {
				t.Fatalf("a client: %s", st)
			}
			up.release <- struct{}{}
			<-status
			if n := up.auth.Count("late.test."); n != 2 {
				t.Fatalf("asked %d times", n)
			}
			pos, _ := r.CacheCounts()
			if e := r.cache.get((&m.Query{Name: string(dnstest.Wire("late.test")[:10]), Type: m.TypeA, Class: m.ClassIN}).CacheKey()); pos != 1 || e == nil || e.outlives(r.set.Load()) {
				t.Fatalf("%d entries, %+v", pos, e)
			}
		})
	}
	// and when nobody asked meanwhile, there is nothing
	up := &slowUpstream{auth: dnstest.NewAuth(), asked: make(chan struct{}, 4), release: make(chan struct{})}
	r := New(settings(), up, stats.New())
	done := make(chan struct{})
	go func() { r.Resolve(dnstest.Query(1, "late.test", m.TypeA, false, false), true); close(done) }()
	<-up.asked
	r.ClearCache()
	close(up.release)
	<-done
	if pos, neg := r.CacheCounts(); pos+neg != 0 {
		t.Fatal("a lookup from before the cache was cleared put its answer in it")
	}
}
