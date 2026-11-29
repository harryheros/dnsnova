package recursor

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
	"github.com/harryheros/dnsnova/internal/locality"
)

// Hint exits: questions leave from the server itself with a fixed network
// for the exit's place (EDNS Client Subnet). cdn.net's servers, in this
// world, answer for the network a question carries when they honor a
// client subnet, and by where the question comes from otherwise.

var (
	hintNet    = netip.MustParsePrefix("45.67.89.0/24")
	hintAnswer = "45.67.89.10"
)

type hintWorld struct {
	*geoWorld
	honor   atomic.Bool // cdn.net's servers answer for the client subnet
	formerr atomic.Bool // and trip over it (FORMERR) instead
	mu      sync.Mutex
	subnets []string // "via server name type network" for each question that carried one
}

func newHintWorld() *hintWorld {
	h := &hintWorld{geoWorld: locNet()}
	h.honor.Store(true)
	return h
}

func (h *hintWorld) send(ctx context.Context, addr netip.AddrPort, q []byte, tcp bool) ([]byte, error) {
	sub, has, err := m.QueryClientSubnet(q)
	if err != nil {
		return nil, err
	}
	via := locality.ServerName
	e := exitOf(ctx)
	if e != nil {
		via = e.name
	}
	msg, _ := parseMessage(q)
	if has {
		h.mu.Lock()
		h.subnets = append(h.subnets, via+" "+addr.Addr().String()+" "+m.NameString(msg.qname)+" "+m.TypeString(msg.qtype)+" "+sub.String())
		h.mu.Unlock()
	}
	if e != nil && !e.tunnel() {
		// a hint exit's questions leave from here: seen as the server's
		ctx = withExit(ctx, nil)
	}
	cdn := addr.Addr() == cdnA
	if cdn && has && h.formerr.Load() {
		return buildMessage(msg.id, m.FlagQR|uint16(m.RcodeFormErr), msg.qname, msg.qtype, nil, nil, nil, false, false, nil), nil
	}
	resp, err := h.geoWorld.send(ctx, addr, q, tcp)
	if err != nil || !cdn || !has || !h.honor.Load() {
		return resp, err
	}
	out, err := parseMessage(resp)
	if err != nil {
		return resp, nil
	}
	for i := range out.answer {
		if out.answer[i].typ == m.TypeA && out.answer[i].name == dotted("edge.cdn.net") {
			out.answer[i].data = netip.MustParseAddr(hintAnswer).AsSlice()
		}
	}
	scoped := m.ClientSubnet(sub)
	scoped[7] = byte(sub.Bits()) // the scope: answered for that network
	return buildMessage(out.id, out.flags, out.qname, out.qtype, out.answer, out.authority, out.additional, true, false, scoped), nil
}

func (h *hintWorld) sent() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.subnets)
}

func newHint(t *testing.T, h *hintWorld, exits ...string) *Recursor {
	t.Helper()
	parsed, err := locality.ParseExits(exits)
	if err != nil {
		t.Fatal(err)
	}
	r := newGeo(t, h.geoWorld, func(c *LocalityConfig) { c.Exits = parsed })
	r.send = h.send
	return r
}

// TestHintExitAnswersForItsPlace: a client of a hint exit gets the answer
// for the exit's network; the network goes only with questions to the
// zone that varies, only for the hint exit's view, and is the one set,
// never anything about a client.
func TestHintExitAnswersForItsPlace(t *testing.T) {
	h := newHintWorld()
	r := newHint(t, h, "exit-a 10.66.1.2 XA", "hint-h ecs:"+hintNet.String()+" XH")
	lc := r.loc.Load()
	if e := lc.exit(2); e.tunnel() || e.socks != nil || e.hint == nil {
		t.Fatal("a hint exit has sockets of its own, or no client subnet option")
	}
	mark(r, "cdn.net")
	x := &locality.Variants{}
	if got := askView(t, r, 2, "site.example.com", x); !slices.Equal(got, []string{hintAnswer}) {
		t.Fatalf("hint exit's client: %v, want %s", got, hintAnswer)
	}
	for view, want := range []string{"198.51.100.10", "203.0.113.10", hintAnswer} {
		if got := askView(t, r, view, "site.example.com", nil); !slices.Equal(got, []string{want}) {
			t.Errorf("view %d: %v, want %s", view, got, want)
		}
	}
	// only the hint exit's questions carry a network, and only its own
	// (learning probes may carry it to other zones too: they ask what was
	// just asked from here, through whichever exit is next)
	sent := h.sent()
	if !slices.Contains(sent, "hint-h 192.0.2.40 edge.cdn.net. A "+hintNet.String()) {
		t.Fatalf("the question to the zone that varies did not carry the hint exit's network: %q", sent)
	}
	for _, s := range sent {
		f := strings.Fields(s)
		if f[0] != "hint-h" || f[4] != hintNet.String() || f[3] == "NS" || f[3] == "DS" || f[3] == "DNSKEY" {
			t.Errorf("a client subnet went with %q", s)
		}
	}
	st := r.Locality()
	if st.Exits[1].Subnet != hintNet.String() || st.Exits[0].Subnet != "" {
		t.Errorf("status subnets %q, %q", st.Exits[0].Subnet, st.Exits[1].Subnet)
	}
	if st.Exits[1].SubnetAnswers == 0 || st.Exits[1].SubnetUsed != st.Exits[1].SubnetAnswers {
		t.Errorf("hint answers %d, used %d: every answer said it used the network", st.Exits[1].SubnetAnswers, st.Exits[1].SubnetUsed)
	}
}

// TestHintExitLearns: probes through a hint exit find that cdn.net answers
// for the network a question carries; a name server that ignores it gives
// the hint exit the server's own answer, and nothing is marked.
func TestHintExitLearns(t *testing.T) {
	for _, honor := range []bool{true, false} {
		h := newHintWorld()
		h.honor.Store(honor)
		r := newHint(t, h, "hint-h ecs:"+hintNet.String()+" XH")
		clock := time.Now()
		var mu sync.Mutex
		r.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
		lc := r.loc.Load()
		for i := 0; i < zoneDiffer; i++ {
			probes := lc.Probes.Load()
			askView(t, r, 0, "site.example.com", nil)
			waitFor(t, "a probe", func() bool { return lc.Probes.Load() > probes })
			waitFor(t, "its result", func() bool {
				lc.zones.mu.RLock()
				defer lc.zones.mu.RUnlock()
				st := lc.zones.m[dotted("cdn.net")]
				// (at least: once the zone is marked, the rest of the same
				// lookup may already ask from every place, and count too)
				return st != nil && (st.run >= i+1 || st.run <= -(i+1))
			})
			mu.Lock()
			clock = clock.Add(probeEvery + time.Second)
			mu.Unlock()
		}
		if got := lc.zones.marked(dotted("edge.cdn.net")); got != honor {
			t.Fatalf("honor %v: cdn.net marked %v", honor, got)
		}
		want := "198.51.100.10"
		if honor {
			want = hintAnswer
		}
		if got := askView(t, r, 1, "site.example.com", nil); !slices.Equal(got, []string{want}) {
			t.Errorf("honor %v: hint exit's client got %v, want %s", honor, got, want)
		}
		if st := r.Locality().Exits[0]; honor != (st.SubnetUsed > 0) {
			t.Errorf("honor %v: %d of %d answers used the network", honor, st.SubnetUsed, st.SubnetAnswers)
		}
	}
}

// TestHintExitWithoutSubnetSupport: a name server that trips over the
// client subnet is asked again without it, and the hint exit's client
// still gets an answer (the server's own).
func TestHintExitWithoutSubnetSupport(t *testing.T) {
	h := newHintWorld()
	h.formerr.Store(true)
	r := newHint(t, h, "hint-h ecs:"+hintNet.String()+" XH")
	mark(r, "cdn.net")
	if got := askView(t, r, 1, "site.example.com", nil); !slices.Equal(got, []string{"198.51.100.10"}) {
		t.Fatalf("got %v", got)
	}
	if st := r.Locality().Exits[0]; st.SubnetAnswers != 0 || !st.Up {
		t.Errorf("answers counted as carrying the network: %d; up %v", st.SubnetAnswers, st.Up)
	}
}

// TestHintScopeMustMatch: a reply's client subnet counts as used only when
// it is for the network asked about (RFC 7871, 7.3) with a scope above 0.
func TestHintScopeMustMatch(t *testing.T) {
	e := &exitPath{hint: m.ClientSubnet(hintNet)}
	opt := func(p netip.Prefix, scope byte) []byte {
		o := m.ClientSubnet(p)
		o[7] = scope
		return o[4:]
	}
	for _, c := range []struct {
		reply []byte
		used  bool
	}{
		{opt(hintNet, 24), true},
		{opt(hintNet, 16), true},
		{opt(hintNet, 0), false},
		{opt(netip.MustParsePrefix("45.67.88.0/24"), 24), false},
		{opt(netip.MustParsePrefix("45.67.0.0/16"), 24), false},
		{nil, false},
		{[]byte{0, 1}, false},
	} {
		before := e.hintUsed.Load()
		e.noteHint(c.reply)
		if used := e.hintUsed.Load() > before; used != c.used {
			t.Errorf("%x: used %v, want %v", c.reply, used, c.used)
		}
	}
	if e.hintAnswers.Load() != 7 {
		t.Errorf("answers %d", e.hintAnswers.Load())
	}
}
