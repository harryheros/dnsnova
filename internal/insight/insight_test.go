package insight

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestDomain(t *testing.T) {
	for in, want := range map[string]string{
		"mail.Google.com.":             "google.com",
		"www.bbc.co.uk.":               "bbc.co.uk",
		"com.":                         "com",
		"4.3.2.1.in-addr.arpa.":        "in-addr.arpa (reverse lookups)",
		"b.a.8.b.d.0.1.0.0.2.ip6.arpa": "ip6.arpa (reverse lookups)",
		".":                            ".",
		"printer.lan.":                 "printer.lan",
	} {
		if got := Domain(in); got != want {
			t.Errorf("Domain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTopHidesRareNames(t *testing.T) {
	now := time.Date(2026, 1, 1, 10, 30, 0, 0, time.UTC)
	top := NewTop(true, 169, now)
	// popular.com from 40 networks, private.example from one network many times.
	for i := 0; i < 40; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("198.%d.%d.7", i/200, i))
		top.Add("popular.com", ip)
	}
	for i := 0; i < 500; i++ {
		top.Add("private.example", netip.MustParseAddr("203.0.113.5"))
		top.Add("private.example", netip.MustParseAddr("203.0.113.99")) // same /24
	}
	l := top.List(time.Hour, now, 10)
	if len(l) != 1 || l[0].Name != "popular.com" || l[0].Count != 40 {
		t.Fatalf("list = %+v", l)
	}
	// After the hour closes the counts are kept, the networks are not
	// merged across hours.
	top.Roll(now.Add(time.Hour))
	for i := 0; i < 3; i++ {
		top.Add("popular.com", netip.MustParseAddr("192.0.2.1"))
	}
	l = top.List(24*time.Hour, now.Add(time.Hour), 10)
	if len(l) != 1 || l[0].Count != 43 {
		t.Fatalf("after roll = %+v", l)
	}
	if l := top.List(time.Hour, now.Add(3*time.Hour), 10); len(l) != 0 {
		t.Fatalf("old hours in 1h list: %+v", l)
	}
}

// A private server lists every name, also one that a single device asks
// for: its users are the administrator's own household or office, and the
// administrator can run the query log anyway, so a threshold hid names
// from no one but the administrator, and a server used by one device (or
// by a router forwarding for everyone) showed empty lists.
func TestTopPrivateListsEveryName(t *testing.T) {
	now := time.Date(2026, 1, 1, 10, 30, 0, 0, time.UTC)
	top := NewTop(true, 24, now)
	top.SetPrivate(true)
	for range 3 {
		top.Add("mine.example", netip.MustParseAddr("192.168.1.10"))
	}
	top.Add("shared.example", netip.MustParseAddr("192.168.1.10"))
	top.Add("shared.example", netip.MustParseAddr("192.168.1.11"))
	top.Add("v6.example", netip.MustParseAddr("2001:db8:1:2::1"))
	l := top.List(time.Hour, now, 10)
	if len(l) != 3 || l[0] != (Entry{"mine.example", 3}) || l[1] != (Entry{"shared.example", 2}) || l[2] != (Entry{"v6.example", 1}) {
		t.Fatalf("list = %+v", l)
	}
	// Names counted while private carry no networks: on a switch to
	// public mode they are not listed until enough networks ask anew.
	top.SetPrivate(false)
	if l := top.List(time.Hour, now, 10); len(l) != 0 {
		t.Fatalf("public: %+v", l)
	}
}

// Threshold is what the overview says a name needs: MinNetworks on a
// public server, nothing on a private one or for a list without a sketch.
func TestTopThreshold(t *testing.T) {
	now := time.Now()
	top := NewTop(true, 24, now)
	if n := top.Threshold(); n != MinNetworks {
		t.Fatalf("public: %d", n)
	}
	top.SetPrivate(true)
	if n := top.Threshold(); n != 0 {
		t.Fatalf("private: %d", n)
	}
	if n := NewTop(false, 24, now).Threshold(); n != 0 {
		t.Fatalf("no sketch: %d", n)
	}
}

// With stats.domain_lists off nothing is counted, and what was counted is
// forgotten at once, so the lists cannot be turned back on to read it.
// Turned on again, they start empty. Setting it to what it already is
// (any other configuration change) keeps what is counted.
func TestTopOff(t *testing.T) {
	now := time.Date(2026, 1, 1, 10, 30, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.168.1.10")
	top := NewTop(true, 24, now)
	top.SetPrivate(true)
	top.Add("a.example", ip)
	top.Roll(now.Add(time.Hour))
	top.Add("b.example", ip)
	top.SetOn(true, now)
	if !top.On() || len(top.List(24*time.Hour, now.Add(time.Hour), 10)) != 2 {
		t.Fatalf("on, set on again: %v %+v", top.On(), top.List(24*time.Hour, now.Add(time.Hour), 10))
	}
	top.SetOn(false, now.Add(time.Hour))
	top.Add("c.example", ip)
	if top.On() {
		t.Fatal("still on")
	}
	if l := top.List(24*time.Hour, now.Add(time.Hour), 10); l == nil || len(l) != 0 {
		t.Fatalf("off: %#v", l)
	}
	held := len(top.past)
	for i := range top.live {
		held += len(top.live[i].m)
	}
	if held != 0 {
		t.Fatalf("off: %d live entries and hours held", held)
	}
	top.SetOn(false, now.Add(time.Hour))
	top.SetOn(true, now.Add(time.Hour))
	if l := top.List(24*time.Hour, now.Add(time.Hour), 10); len(l) != 0 {
		t.Fatalf("on again, before any query: %+v", l)
	}
	top.Add("d.example", ip)
	if l := top.List(24*time.Hour, now.Add(time.Hour), 10); len(l) != 1 || l[0].Name != "d.example" {
		t.Fatalf("on again: %+v", l)
	}
}

// Queries being counted while the lists are turned off leave nothing
// behind: once SetOn(false) returns, no name is held or added.
func TestTopOffWhileCounting(t *testing.T) {
	now := time.Now()
	for _, private := range []bool{false, true} {
		top := NewTop(true, 24, now)
		top.SetPrivate(private)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for g := range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(g)})
				for i := 0; ; i++ {
					select {
					case <-stop:
						return
					default:
					}
					top.Add(fmt.Sprintf("n%d.example", i%64), ip)
				}
			}()
		}
		time.Sleep(20 * time.Millisecond)
		top.SetOn(false, now)
		time.Sleep(20 * time.Millisecond)
		close(stop)
		wg.Wait()
		for i := range top.live {
			if n := len(top.live[i].m); n != 0 {
				t.Fatalf("private %v: %d names held after turning off", private, n)
			}
		}
	}
}

func TestTopBounded(t *testing.T) {
	now := time.Now()
	top := NewTop(false, 2, now)
	ip := netip.MustParseAddr("192.0.2.1")
	for i := 0; i < 200000; i++ {
		top.Add(fmt.Sprintf("r%d.example", i), ip)
	}
	n := 0
	for i := range top.live {
		n += len(top.live[i].m)
	}
	if n > shards*shardCap {
		t.Fatalf("%d live entries", n)
	}
	for h := 1; h <= 5; h++ {
		top.Roll(now.Add(time.Duration(h) * time.Hour))
	}
	if len(top.past) != 2 {
		t.Fatalf("kept %d hours", len(top.past))
	}
}

func TestQueryLog(t *testing.T) {
	now := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	l := NewQueryLog()
	ip4, ip6 := netip.MustParseAddr("203.0.113.77"), netip.MustParseAddr("2001:db8:1:2::9")
	l.Add(Query{Time: now, Name: "off.example"}, ip4)
	if l.State(now).Count != 0 {
		t.Fatal("recorded while off")
	}
	l.Start(15*time.Minute, false, now)
	l.Add(Query{Time: now.Add(time.Minute), Name: "a.example"}, ip4)
	l.Add(Query{Time: now.Add(2 * time.Minute), Name: "b.example"}, ip6)
	r := l.Recent(10, "", now.Add(3*time.Minute))
	if len(r) != 2 || r[0].Client != "2001:db8:1::/48" || r[1].Client != "203.0.113.x" {
		t.Fatalf("recent = %+v", r)
	}
	if r := l.Recent(10, "a.ex", now.Add(3*time.Minute)); len(r) != 1 {
		t.Fatalf("filter: %+v", r)
	}
	// It stops by itself, and the records go an hour later.
	l.Add(Query{Time: now.Add(16 * time.Minute), Name: "late.example"}, ip4)
	if st := l.State(now.Add(16 * time.Minute)); st.On || st.Count != 2 {
		t.Fatalf("after expiry: %+v", st)
	}
	if st := l.State(now.Add(15*time.Minute + QueryLogKeep)); st.Count != 0 {
		t.Fatalf("records kept: %+v", st)
	}
	l.Start(time.Hour, true, now)
	l.Add(Query{Time: now, Name: "x"}, ip4)
	if r := l.Recent(1, "", now); r[0].Client != "203.0.113.77" {
		t.Fatalf("full ip: %+v", r)
	}
	l.Stop(now)
	if st := l.State(now); st.On || st.Count != 0 {
		t.Fatalf("after stop: %+v", st)
	}
}
