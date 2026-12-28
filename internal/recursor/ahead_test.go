package recursor

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
)

// line is a network on which every question takes one round trip. It
// writes down what was asked, when each question left and when its answer
// was back, so that a test can tell what was asked at the same time.
type line struct {
	mu    sync.Mutex
	hop   time.Duration
	step  int
	sent  map[string]int // "name type" -> step
	back  map[string]int
	asked []string // "server name type"
}

const hop = 20 * time.Millisecond

func online(r *Recursor) *line {
	l := &line{hop: hop}
	l.reset()
	send := r.send
	r.send = func(ctx context.Context, a netip.AddrPort, q []byte, tcp bool) ([]byte, error) {
		msg, _ := parseMessage(q)
		what := m.NameString(msg.qname) + " " + m.TypeString(msg.qtype)
		l.mu.Lock()
		l.step++
		l.sent[what] = l.step
		l.asked = append(l.asked, a.Addr().String()+" "+what)
		l.mu.Unlock()
		select {
		case <-time.After(l.hop):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		resp, err := send(ctx, a, q, tcp)
		l.mu.Lock()
		l.step++
		l.back[what] = l.step
		l.mu.Unlock()
		return resp, err
	}
	return l
}

func (l *line) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.step, l.sent, l.back, l.asked = 0, map[string]int{}, map[string]int{}, nil
}

// questions waits until nothing is under way, and returns what was asked.
func (l *line) questions() []string {
	n := -1
	for {
		l.mu.Lock()
		if len(l.asked) == n && len(l.back) == len(l.sent) {
			defer l.mu.Unlock()
			return slices.Clone(l.asked)
		}
		n = len(l.asked)
		l.mu.Unlock()
		time.Sleep(2 * l.hop)
	}
}

// together reports whether a was asked while b's answer was still awaited,
// and the other way round.
func (l *line) together(a, b string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sent[a] > 0 && l.sent[b] > 0 && l.sent[a] < l.back[b] && l.sent[b] < l.back[a]
}

// A signed zone's keys are asked for along with the name, not after its
// answer: the lookup takes one round trip less, and no question more.
func TestKeysAreAskedWithTheAnswer(t *testing.T) {
	r, _ := newSignedTest(t)
	l := online(r)
	if msg := askDO(t, r, "www.ed.com.", m.TypeA); msg.flags&m.FlagAD == 0 {
		t.Fatal("not validated")
	}
	if q := l.questions(); len(q) != 7 { // the root's name servers, com, ed.com, www.ed.com; three key sets
		t.Fatalf("%d questions: %v", len(q), q)
	}
	if !l.together("ed.com. DNSKEY", "www.ed.com. A") {
		t.Fatalf("the keys of ed.com were not asked for with the answer: %v, %v", l.sent, l.back)
	}
	if !l.together("com. DNSKEY", ". DNSKEY") {
		t.Fatalf("the keys of com were not asked for with the root's: %v, %v", l.sent, l.back)
	}
	l.reset()
	if msg := askDO(t, r, "www.example.com.", m.TypeA); msg.flags&m.FlagAD == 0 {
		t.Fatal("not validated")
	}
	if q := l.questions(); len(q) != 3 || !l.together("example.com. DNSKEY", "www.example.com. A") {
		t.Fatalf("%v; sent %v, back %v", q, l.sent, l.back)
	}
	// keys that are known are not asked for again
	l.reset()
	askDO(t, r, "mail.example.com.", m.TypeA)
	if q := l.questions(); len(q) != 1 {
		t.Fatalf("a second name: %v", q)
	}
	// nothing that does not validate gets through sooner
	for _, name := range []string{"www.badsig.com.", "www.expired.com."} {
		if msg := askDO(t, r, name, m.TypeA); msg.rcode != m.RcodeServFail {
			t.Errorf("%s: %d", name, msg.rcode)
		}
	}
}

// Without validation, below unsigned zones and under a negative trust
// anchor no keys are asked for.
func TestNoKeysWithoutNeed(t *testing.T) {
	r, _ := newSignedTest(t, "badsig.com")
	l := online(r)
	askDO(t, r, "www.badsig.com.", m.TypeA)
	c := *r.cfg.Load()
	c.DNSSEC = false
	r.SetConfig(c)
	askDO(t, r, "www.ed.com.", m.TypeA)
	for _, q := range l.questions() {
		if strings.HasSuffix(q, " badsig.com. DNSKEY") || strings.HasSuffix(q, " ed.com. DNSKEY") {
			t.Error(q)
		}
	}
}

func hosting() *fakeNet {
	n := world()
	n.servers[comA].zones[0] = zone("com.",
		"example.com. NS ns1.example.com.", "ns1.example.com. A 192.0.2.10",
		"shop.com. NS ns1.host.org.", "shop.com. NS ns2.host.org.",
		"bank.com. NS ns.bank.com.", "ns.bank.com. A 192.0.2.30",
		"knot1.com. NS a.knot2.com.", "knot1.com. NS b.knot2.com.",
		"knot2.com. NS a.knot1.com.", "knot2.com. NS b.knot1.com.")
	ns2 := netip.MustParseAddr("192.0.2.21")
	n.servers[hostA].zones = []*fakeZone{
		zone("host.org.", "ns.host.org. A 192.0.2.20", "ns1.host.org. A 192.0.2.20", "ns2.host.org. A 192.0.2.21"),
		zone("shop.com.", "www.shop.com. A 198.51.100.7"),
	}
	n.servers[ns2] = &fakeServer{zones: n.servers[hostA].zones}
	return n
}

// Name servers whose addresses did not come with the referral are looked
// up at the same time, and the way to them is asked for once.
func TestNameServersAreLookedUpTogether(t *testing.T) {
	r := newTest(t, hosting(), true)
	l := online(r)
	if got := addrs(ask(t, r, "www.shop.com.", m.TypeA)); len(got) != 1 {
		t.Fatal(got)
	}
	q := l.questions()
	if !l.together("ns1.host.org. A", "ns2.host.org. A") {
		t.Fatalf("one after the other: %v, %v", l.sent, l.back)
	}
	seen := map[string]int{}
	for _, x := range q {
		_, what, _ := strings.Cut(x, " ")
		if seen[what]++; seen[what] > 1 {
			t.Errorf("asked twice: %s", x)
		}
	}
}

// Many names of one site at once, as a browser asks: where the site is, is
// asked for once.
func TestSharedWayIsAskedOnce(t *testing.T) {
	r := newTest(t, hosting(), true)
	l := online(r)
	ask(t, r, "www.bank.com.", m.TypeA) // com known
	l.reset()
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() { askCtx(r, fmt.Sprintf("img%d.example.com.", i), m.TypeA, false) })
	}
	wg.Wait()
	way := 0
	for _, q := range l.questions() {
		if strings.HasPrefix(q, comA.String()+" ") {
			way++
		}
	}
	if way != 1 {
		t.Fatalf("com was asked %d times where example.com is", way)
	}
}

// Two zones whose name servers are in each other can never be resolved.
// Lookups that wait for one another find out at once, rather than waiting
// until their time is up.
func TestKnotIsFoundAtOnce(t *testing.T) {
	for range 20 {
		r := newTest(t, hosting(), true)
		start := time.Now()
		var wg sync.WaitGroup
		for _, name := range []string{"www.knot1.com.", "www.knot2.com.", "a.knot1.com.", "b.knot2.com."} {
			wg.Go(func() {
				if _, err := askCtx(r, name, m.TypeA, false); err == nil {
					t.Error(name, "resolved")
				}
			})
		}
		wg.Wait()
		if d := time.Since(start); d > time.Second {
			t.Fatalf("took %v", d)
		}
	}
}

// Asking at the same time gives no more to spend: all of a lookup's
// helpers share its budget.
func TestHelpersShareTheBudget(t *testing.T) {
	n := world()
	var lines []string
	// every zone's servers are in two more zones, and so on without end
	for i := range 400 {
		lines = append(lines, fmt.Sprintf("z%d.com. NS a.z%d.com.", i, 2*i+1), fmt.Sprintf("z%d.com. NS b.z%d.com.", i, 2*i+2))
	}
	n.servers[comA].zones[0] = zone("com.", lines...)
	r := newTest(t, n, true)
	if _, err := askCtx(r, "www.z0.com.", m.TypeA, false); err == nil {
		t.Fatal("resolved")
	}
	time.Sleep(200 * time.Millisecond)
	if q := r.Stats.Queries.Load(); q > maxQueriesPerTask {
		t.Fatalf("%d questions for one name", q)
	}
}

// Where no zone is cut is asked once for all the names below, and the
// servers above still see no more of the name.
func TestNoCutIsRemembered(t *testing.T) {
	n := world()
	deep := zone("example.com.", "u1.a.b.c.example.com. A 198.51.100.1", "u2.a.b.c.example.com. A 198.51.100.2", "u3.a.b.c.example.com. A 198.51.100.3")
	n.servers[exA].zones[0], n.servers[ex2A].zones[0] = deep, deep
	r := newTest(t, n, true)
	now := time.Now()
	r.now = func() time.Time { return now }
	ask(t, r, "u1.a.b.c.example.com.", m.TypeA)
	count := func() int64 { return n.servers[exA].queries.Load() + n.servers[ex2A].queries.Load() }
	before := count()
	if got := addrs(ask(t, r, "u2.a.b.c.example.com.", m.TypeA)); !slices.Equal(got, []string{"198.51.100.2"}) {
		t.Fatal(got)
	}
	if q := count() - before; q != 1 {
		t.Fatalf("%d questions for the second name, want 1", q)
	}
	for _, a := range []netip.Addr{rootA, comA} {
		n.servers[a].seen.Range(func(k, _ any) bool {
			if s := k.(string); s != "." && s != "com." && !(a == comA && s == "example.com.") {
				t.Errorf("%s was asked for %s", a, s)
			}
			return true
		})
	}
	// a zone delegated there later is still found
	subA := netip.MustParseAddr("192.0.2.60")
	n.servers[subA] = &fakeServer{zones: []*fakeZone{zone("b.c.example.com.", "new.a.b.c.example.com. A 198.51.100.9")}}
	cut := zone("example.com.", "b.c.example.com. NS ns.b.c.example.com.", "ns.b.c.example.com. A 192.0.2.60")
	n.servers[exA].zones[0], n.servers[ex2A].zones[0] = cut, cut
	if got := addrs(ask(t, r, "new.a.b.c.example.com.", m.TypeA)); !slices.Equal(got, []string{"198.51.100.9"}) {
		t.Fatalf("below a new zone cut: %v", got)
	}
}

// After a zone's servers mishandled a shortened name, they are asked for
// full names at once; those above them never are.
func TestFullNamesAreRemembered(t *testing.T) {
	for _, broken := range []string{"lame", "denies"} {
		n := world()
		z := zone("example.com.", "u1.a.b.c.example.com. A 198.51.100.1", "u2.a.b.c.example.com. A 198.51.100.2")
		for _, a := range []netip.Addr{exA, ex2A} {
			n.servers[a].zones[0] = z
			n.servers[a].entLame, n.servers[a].entNX = broken == "lame", broken == "denies"
		}
		r := newTest(t, n, true)
		ask(t, r, "u1.a.b.c.example.com.", m.TypeA)
		count := func() int64 { return n.servers[exA].queries.Load() + n.servers[ex2A].queries.Load() }
		before := count()
		if got := addrs(ask(t, r, "u2.a.b.c.example.com.", m.TypeA)); len(got) != 1 {
			t.Fatal(got)
		}
		if q := count() - before; q != 1 {
			t.Errorf("%s: %d questions for the second name, want 1", broken, q)
		}
		for _, a := range []netip.Addr{rootA, comA} {
			if _, ok := n.servers[a].seen.Load("u2.a.b.c.example.com."); ok {
				t.Errorf("%s: %s saw the whole name", broken, a)
			}
		}
	}
	// a name that does not exist says nothing about the servers
	n := world()
	r := newTest(t, n, true)
	ask(t, r, "x.y.nope.example.com.", m.TypeA)
	if r.fullNames(dotted("example.com.")) || r.fullNames("") || r.fullNames(dotted("com.")) {
		t.Error("asked for full names after an honest NXDOMAIN")
	}
}

// A zone none of whose servers answer costs its timeouts once, not once
// for every name in it, and is back soon after they are.
func TestSilentZone(t *testing.T) {
	n := world()
	n.servers[exA].silent, n.servers[ex2A].silent = true, true
	r := newTest(t, n, true)
	var clock atomic.Int64
	r.now = func() time.Time { return time.Now().Add(time.Duration(clock.Load())) }
	if _, err := askCtx(r, "www.example.com.", m.TypeA, false); err == nil {
		t.Fatal("answered")
	}
	count := func() int64 { return n.servers[exA].queries.Load() + n.servers[ex2A].queries.Load() }
	before, start := count(), time.Now()
	for i := range 50 {
		if _, err := askCtx(r, fmt.Sprintf("n%d.example.com.", i), m.TypeA, false); !errors.Is(err, ErrUnreachable) {
			t.Fatal(err)
		}
	}
	if q, d := count()-before, time.Since(start); q != 0 || d > 200*time.Millisecond {
		t.Fatalf("50 names in a silent zone: %d questions, %v", q, d)
	}
	// other zones are not affected
	if got := addrs(ask(t, r, "www.bank.com.", m.TypeA)); len(got) != 1 {
		t.Fatal(got)
	}
	// after the pause one lookup tries, and the others do not wait for it
	clock.Store(int64(3 * time.Second))
	before = count()
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() { askCtx(r, fmt.Sprintf("m%d.example.com.", i), m.TypeA, false) })
	}
	wg.Wait()
	if q := count() - before; q == 0 || q > 3 {
		t.Fatalf("%d questions from 20 lookups after the pause", q)
	}
	// they answer again: the next lookup after a pause finds out
	n.servers[exA].silent, n.servers[ex2A].silent = false, false
	clock.Store(int64(20 * time.Second))
	if got := addrs(ask(t, r, "www.example.com.", m.TypeA)); len(got) != 1 {
		t.Fatal(got)
	}
	if got := addrs(ask(t, r, "a.b.c.example.com.", m.TypeA)); len(got) != 1 {
		t.Fatal(got)
	}
}

// Servers that refuse shortened names were down, and are back: the lookup
// that tries them again also asks for the full name, and finds out.
func TestSilentZoneThatRefusesShortNamesIsBack(t *testing.T) {
	n := world()
	r := newTest(t, n, true)
	var clock atomic.Int64
	r.now = func() time.Time { return time.Now().Add(time.Duration(clock.Load())) }
	send := r.send
	var down atomic.Bool
	r.send = func(ctx context.Context, a netip.AddrPort, q []byte, tcp bool) ([]byte, error) {
		if a.Addr() == exA || a.Addr() == ex2A {
			if down.Load() {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			msg, _, err := m.ParseQuery(q)
			if err == nil && (msg.Name == dotted("c.example.com.") || msg.Name == dotted("b.c.example.com.")) {
				return buildMessage(msg.ID, m.FlagQR|m.RcodeRefused, msg.Name, msg.Type, nil, nil, nil, false, false, nil), nil
			}
		}
		return send(ctx, a, q, tcp)
	}
	down.Store(true)
	if _, err := askCtx(r, "a.b.c.example.com.", m.TypeA, false); err == nil {
		t.Fatal("answered")
	}
	if r.SilentZones() != 1 {
		t.Fatal("not held to be silent")
	}
	down.Store(false)
	clock.Store(int64(31 * time.Second))
	if got := addrs(ask(t, r, "a.b.c.example.com.", m.TypeA)); len(got) != 1 {
		t.Fatal(got)
	}
	if r.SilentZones() != 0 {
		t.Fatal("still held to be silent")
	}
}

// When the network here is down everything is silent. Top-level domains
// are asked again the moment it is back.
func TestTopLevelIsNeverSilent(t *testing.T) {
	n := world()
	for _, s := range n.servers {
		s.silent = true
	}
	r := newTest(t, n, true)
	askCtx(r, "www.example.com.", m.TypeA, false)
	for _, s := range n.servers {
		s.silent = false
	}
	if got := addrs(ask(t, r, "www.example.com.", m.TypeA)); len(got) != 1 {
		t.Fatal(got)
	}
	var z silentZones
	now := time.Now()
	for range 5 {
		z.failed("", now)
		z.failed(dotted("com."), now)
		z.failed(dotted("example.com."), now)
	}
	wait := func(zone string, now time.Time) error { _, err := z.wait(zone, now); return err }
	if wait("", now) != nil || wait(dotted("com."), now) != nil || wait(dotted("example.com."), now) == nil {
		t.Fatal("which zones count as silent")
	}
	if wait(dotted("example.com."), now.Add(silentPauseMax)) != nil {
		t.Fatal("a pause longer than the longest")
	}
	z.answered(dotted("example.com."))
	if wait(dotted("example.com."), now) != nil || z.known.Load() != 0 {
		t.Fatal("not forgotten after an answer")
	}
}

// Hedges stop when nearly every question needs one: it is the line here
// that is slow.
func TestHedgesHaveABudget(t *testing.T) {
	var h hedgeBudget
	hedged := 0
	for range 10000 {
		h.asked()
		if h.left() {
			h.spent()
			hedged++
		}
	}
	if hedged > 10000/hedgeCost+hedgeBurst/hedgeCost+1 || hedged < 2000 {
		t.Fatalf("%d hedges for 10000 questions", hedged)
	}
	for range 10000 { // quiet again
		h.asked()
	}
	if !h.left() || h.used.Load() != 0 {
		t.Fatal("not paid back")
	}
}

// RFC 8020, where it is proven: nothing exists below a name that does not
// exist, also in a zone with NSEC3, which proves it for one name at a time.
func TestNothingBelowAProvenNXDomain(t *testing.T) {
	r, net := newSignedTest(t)
	at := netip.MustParseAddr("127.77.0.1") // its name server's address is not in the fixture
	net.byAddr[at] = []string{dotted("example.net.")}
	r.storeDeleg(r.epoch.Load(), &delegation{zone: dotted("example.net."), ns: []nsHost{{name: dotted("ns-net.dns-host.org."), addrs: []netip.Addr{at}}}, signed: true}, 3600)
	if msg := askDO(t, r, "nope.example.net.", m.TypeA); msg.rcode != m.RcodeNXDomain || msg.flags&m.FlagAD == 0 {
		t.Fatalf("rcode %d, flags %x", msg.rcode, msg.flags)
	}
	before := r.Stats.Queries.Load()
	msg := askDO(t, r, "a.b.nope.example.net.", m.TypeAAAA)
	if msg.rcode != m.RcodeNXDomain || msg.flags&m.FlagAD == 0 || len(msg.authority) == 0 {
		t.Fatalf("below it: rcode %d, flags %x", msg.rcode, msg.flags)
	}
	if q := r.Stats.Queries.Load() - before; q != 0 {
		t.Fatalf("%d questions", q)
	}
	// the proof holds for the longer name too: a client can check it
	sets := groupRRsets(msg.authority)
	s, _ := nsec3sFor(sets, dotted("a.b.nope.example.net."), dotted("example.net."))
	if proveNXDomainNSEC3(s, dotted("a.b.nope.example.net.")) != proofSecure {
		t.Fatal("the proof given does not prove it")
	}
	// unsigned zones are asked: some of their servers deny too much
	n := world()
	r2 := newTest(t, n, true)
	ask(t, r2, "nope.example.com.", m.TypeA)
	before = r2.Stats.Queries.Load()
	ask(t, r2, "a.nope.example.com.", m.TypeA)
	if r2.Stats.Queries.Load() == before {
		t.Fatal("an unproven NXDOMAIN was taken for all names below it")
	}
}

// A zone that hands out a few of many addresses in turn, to everyone alike,
// does not answer by where it is asked from.
func TestRoundRobinIsNotLocality(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	some := func(first, of, n int) map[netip.Prefix]bool {
		out := map[netip.Prefix]bool{}
		for range n {
			out[netip.MustParsePrefix(fmt.Sprintf("10.%d.%d.0/24", first, rng.IntN(of)))] = true
		}
		return out
	}
	now := time.Now()
	wrong := 0
	for range 200 { // zones, each probed for an hour
		var z zoneTable
		for range 180 {
			if now = now.Add(probeEvery); !z.probeDue("\x01z", now) {
				continue
			}
			here, there := some(1, 20, 1), some(1, 20, 1)
			var again map[netip.Prefix]bool
			if !overlap(here, there) {
				again = some(1, 20, 1)
			}
			z.result("\x01z", here, again, []map[netip.Prefix]bool{there}, now, 24*time.Hour)
			if z.marked("\x01z") {
				wrong++
				break
			}
		}
	}
	if wrong > 10 {
		t.Errorf("%d of 200 round-robin zones taken for ones that answer by place", wrong)
	}
	// one that does answer by place is found as fast as before
	var z zoneTable
	for range zoneDiffer {
		z.result("\x01g", some(1, 1, 1), some(1, 1, 1), []map[netip.Prefix]bool{some(2, 1, 1)}, now, time.Hour)
	}
	if !z.marked("\x01g") {
		t.Error("answers by place, not found")
	}
	// and one that does both, a little later
	n := 0
	for ; n < 20 && !z.marked("\x01b"); n++ {
		z.result("\x01b", some(1, 12, 1), some(1, 12, 1), []map[netip.Prefix]bool{some(2, 12, 1)}, now, time.Hour)
	}
	if !z.marked("\x01b") || n > zoneRotates+1 {
		t.Errorf("answers by place and in turn: found after %d", n)
	}
	// one marked by mistake is let go once its answers give it away
	var o zoneTable
	o.m = map[string]*zoneState{"\x01r": {varies: true, run: zoneDiffer, until: now.Add(time.Hour)}}
	o.nmarked.Store(1)
	for n = 0; n < 200 && o.marked("\x01r"); n++ {
		o.result("\x01r", some(1, 20, 2), nil, []map[netip.Prefix]bool{some(1, 20, 2), some(1, 20, 2)}, now, time.Hour)
	}
	if o.marked("\x01r") {
		t.Error("a round-robin zone stays marked")
	}
}

// What is looked up on the way of a measurement through an exit is asked
// from here.
func TestExitIsForTheZoneAlone(t *testing.T) {
	g := locNet()
	addRecs(g.servers[netA].zones[0], "far.net. NS ns.host.org.")
	g.servers[hostA].zones = append(g.servers[hostA].zones, zone("far.net.", "www.far.net. A 198.51.100.77"))
	r := newGeo(t, g, nil)
	q := buildQuery(7, dotted("www.far.net."), m.TypeA, true, nil)
	q[2] |= 1
	resp, err := r.ExchangeExit(context.Background(), q, "exit-a")
	if err != nil {
		t.Fatal(err)
	}
	if msg, _ := parseMessage(resp); len(addrs(msg)) != 1 {
		t.Fatalf("%+v", msg)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, s := range g.other {
		if !strings.HasSuffix(s, " www.far.net. A") {
			t.Errorf("asked through the exit: %s", s)
		}
	}
	if len(g.other) == 0 {
		t.Error("the zone itself was not asked through the exit")
	}
}
