package resolver

import (
	"bytes"
	"context"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
	"github.com/harryheros/dnsnova/internal/dnstest"
	"github.com/harryheros/dnsnova/internal/stats"
)

// geoUpstream answers every name with an address of the network a query
// carries (its first three bytes, then 1), or 198.18.0.1 for a query
// without one, and says in its own client subnet option how far the
// answer holds.
type geoUpstream struct {
	mu    sync.Mutex
	asked []string // the network each query carried, "" for none
	scope int      // the scope it answers with
	noOpt bool     // answers without an option
	other bool     // answers with an option for another network
	fail  bool     // answers SERVFAIL
}

func (u *geoUpstream) Exchange(_ context.Context, msg []byte) ([]byte, error) {
	q, _, err := m.ParseQuery(msg)
	if err != nil {
		return nil, err
	}
	p, ok, err := m.QueryClientSubnet(msg)
	if err != nil {
		return nil, err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if ok {
		u.asked = append(u.asked, p.String())
	} else {
		u.asked = append(u.asked, "")
	}
	if u.fail {
		return m.ErrorResponse(msg, q, m.RcodeServFail), nil
	}
	addr := []byte{198, 18, 0, 1}
	if ok && p.Addr().Is4() {
		a := p.Addr().As4()
		addr = []byte{a[0], a[1], a[2], 1}
	} else if ok {
		addr = []byte{198, 18, 6, 1}
	}
	resp := m.Answer(msg, q, 300, addr)
	if ok && !u.noOpt {
		o := m.ClientSubnet(p)
		if u.other {
			o = m.ClientSubnet(netip.MustParsePrefix("100.0.0.0/24"))
		}
		o[7] = byte(u.scope)
		resp = m.AddOptions(resp, o)
	}
	return resp, nil
}

func (u *geoUpstream) sent() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.asked)
}

func newSubnetTest(t *testing.T, scope int) (*Resolver, *geoUpstream, *clock) {
	t.Helper()
	up := &geoUpstream{scope: scope}
	s := settings()
	s.ClientSubnets = &SubnetPolicy{Bits4: 24, Bits6: 56}
	r := New(s, up, stats.New())
	c := &clock{t: time.Now()}
	r.now = c.now
	return r, up, c
}

// ask resolves name for a client at client, with opt (a client subnet
// option, or nil) in its query, and returns the answer's address, the
// response's client subnet option (network and scope, if any) and the
// status.
func askFrom(t *testing.T, r *Resolver, name, client string, opt []byte) (addr string, echo string, status string) {
	t.Helper()
	q := dnstest.Query(7, name, m.TypeA, true, false)
	if opt != nil {
		q = m.AddOptions(q, opt)
	}
	res := r.ResolveOpts(q, Opts{UDP: true, Client: netip.MustParseAddr(client)})
	if res.Resp == nil {
		t.Fatalf("%s from %s: no response", name, client)
	}
	if p, scope, ok, err := m.ClientSubnetScope(res.Resp); err != nil {
		t.Fatalf("response's client subnet option: %v", err)
	} else if ok {
		echo = p.String() + " scope " + string(rune('0'+scope/10)) + string(rune('0'+scope%10))
	}
	return firstA(t, res.Resp), echo, res.Status
}

func firstA(t *testing.T, resp []byte) string {
	t.Helper()
	_, off, err := m.ReadQName(resp, m.HeaderLen)
	if err != nil {
		t.Fatal(err)
	}
	var out string
	_, err = m.WalkRRs(resp, off+4, int(m.U16(resp, 6)), func(rr m.RR) error {
		if rr.Type == m.TypeA && out == "" {
			a, _ := netip.AddrFromSlice(resp[rr.RDOff:rr.End])
			out = a.String()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func subnetOpt(s string) []byte { return m.ClientSubnet(netip.MustParsePrefix(s)) }

// TestClientNetworkSentAndKeptByScope: a client's /24 goes upstream, and
// an answer for a /24 serves that /24 alone.
func TestClientNetworkSentAndKeptByScope(t *testing.T) {
	r, up, _ := newSubnetTest(t, 24)
	if a, _, st := askFrom(t, r, "geo.test", "45.67.89.10", nil); a != "45.67.89.1" || st != "miss" {
		t.Fatalf("first client: %s %s", a, st)
	}
	if a, _, st := askFrom(t, r, "geo.test", "45.67.89.200", nil); a != "45.67.89.1" || st != "hit" {
		t.Fatalf("same network: %s %s", a, st)
	}
	if a, _, st := askFrom(t, r, "geo.test", "45.67.90.10", nil); a != "45.67.90.1" || st != "miss" {
		t.Fatalf("another network got %s (%s): an answer for one network served another", a, st)
	}
	if got := up.sent(); !slices.Equal(got, []string{"45.67.89.0/24", "45.67.90.0/24"}) {
		t.Fatalf("sent %q", got)
	}
	// IPv6: its /56
	if _, _, st := askFrom(t, r, "geo.test", "2a00:1:2:3::9", nil); st != "miss" {
		t.Fatal(st)
	}
	if _, _, st := askFrom(t, r, "geo.test", "2a00:1:2:3f::9", nil); st != "hit" {
		t.Fatalf("same /56: %s", st)
	}
	if got := up.sent(); got[len(got)-1] != "2a00:1:2::/56" {
		t.Fatalf("IPv6 sent %q", got)
	}
}

// TestClientNetworkScopes: scope 0 serves everyone; a wider scope serves
// the networks within it; an answer without an option is for everyone;
// one with an option for another network, only for the network asked.
func TestClientNetworkScopes(t *testing.T) {
	r, up, _ := newSubnetTest(t, 0)
	askFrom(t, r, "everyone.test", "45.67.89.10", nil)
	if a, _, st := askFrom(t, r, "everyone.test", "46.1.2.3", nil); st != "hit" || a != "45.67.89.1" {
		t.Fatalf("scope 0: %s %s", a, st)
	}
	if _, _, st := askFrom(t, r, "everyone.test", "192.168.1.5", nil); st != "hit" {
		t.Fatalf("scope 0, a client without a network: %s", st)
	}

	up.scope = 16
	askFrom(t, r, "wide.test", "45.67.89.10", nil)
	if _, _, st := askFrom(t, r, "wide.test", "45.67.200.1", nil); st != "hit" {
		t.Fatalf("within the /16: %s", st)
	}
	if _, _, st := askFrom(t, r, "wide.test", "45.68.0.1", nil); st != "miss" {
		t.Fatalf("outside the /16: %s", st)
	}

	up.noOpt = true
	askFrom(t, r, "noopt.test", "45.67.89.10", nil)
	if _, _, st := askFrom(t, r, "noopt.test", "47.0.0.1", nil); st != "hit" {
		t.Fatalf("no option in the answer: %s (RFC 7871 7.3.1: for everyone)", st)
	}

	up.noOpt, up.other = false, true
	askFrom(t, r, "other.test", "45.67.89.10", nil)
	if _, _, st := askFrom(t, r, "other.test", "45.67.89.11", nil); st != "hit" {
		t.Fatalf("same network after a mismatched option: %s", st)
	}
	if _, _, st := askFrom(t, r, "other.test", "45.67.90.1", nil); st != "miss" {
		t.Fatalf("a mismatched option made an answer everyone's: %s", st)
	}
}

// TestClientsWithoutNetwork: a client on a private network, or whose query
// says /0, is asked for without one, and that answer (for the server's own
// place) is kept from clients with a network (RFC 7871 7.3.1).
func TestClientsWithoutNetwork(t *testing.T) {
	r, up, _ := newSubnetTest(t, 24)
	if a, _, _ := askFrom(t, r, "geo.test", "192.168.1.5", nil); a != "198.18.0.1" {
		t.Fatalf("private client: %s", a)
	}
	if a, echo, st := askFrom(t, r, "geo.test", "45.67.89.10", subnetOpt("0.0.0.0/0")); st != "hit" || a != "198.18.0.1" || echo != "0.0.0.0/0 scope 00" {
		t.Fatalf("/0 from a public client: %s %s %s", a, echo, st)
	}
	if a, _, st := askFrom(t, r, "geo.test", "45.67.89.10", nil); st != "miss" || a != "45.67.89.1" {
		t.Fatalf("a client with a network got the answer for none: %s %s", a, st)
	}
	if got := up.sent(); !slices.Equal(got, []string{"", "45.67.89.0/24"}) {
		t.Fatalf("sent %q", got)
	}
	for _, c := range []string{"10.1.2.3", "100.64.1.1", "127.0.0.1", "fd00::1", "::1"} {
		if _, _, st := askFrom(t, r, "geo.test", c, nil); st != "hit" {
			t.Errorf("%s: %s", c, st)
		}
	}
	if got := up.sent(); len(got) != 2 {
		t.Fatalf("networks not on the internet were sent: %q", got[2:])
	}
}

// TestClientsOwnOption: a query's own client subnet is used (cut to the
// policy's length), from wherever it comes (a forwarder in front adds it),
// and answered with the scope.
func TestClientsOwnOption(t *testing.T) {
	r, up, _ := newSubnetTest(t, 24)
	if a, echo, _ := askFrom(t, r, "geo.test", "192.168.1.5", subnetOpt("45.67.89.77/32")); a != "45.67.89.1" || echo != "45.67.89.77/32 scope 24" {
		t.Fatalf("own option: %s %s", a, echo)
	}
	if got := up.sent(); !slices.Equal(got, []string{"45.67.89.0/24"}) {
		t.Fatalf("sent %q, want the option cut to /24", got)
	}
	if _, echo, st := askFrom(t, r, "geo.test", "45.67.89.10", subnetOpt("45.67.89.0/24")); st != "hit" || echo != "45.67.89.0/24 scope 24" {
		t.Fatalf("same network: %s %s", echo, st)
	}
	if _, echo, _ := askFrom(t, r, "geo.test", "45.67.89.10", nil); echo != "" {
		t.Fatalf("a query without an option got one back: %s", echo)
	}
	if _, _, st := askFrom(t, r, "geo.test", "45.67.89.10", subnetOpt("10.0.0.0/8")); st != "miss" {
		t.Fatalf("a private network in the option: %s", st) // sent without one
	}
	bad := dnstest.Query(9, "geo.test", m.TypeA, true, false)
	bad = m.AddOptions(bad, []byte{0, 8, 0, 4, 0, 9, 24, 0})
	if res := r.ResolveOpts(bad, Opts{UDP: true, Client: netip.MustParseAddr("45.67.89.10")}); m.Rcode(res.Resp) != m.RcodeFormErr {
		t.Fatalf("malformed option: rcode %d", m.Rcode(res.Resp))
	}
}

// TestClientNetworkFailures: a failure is kept for the network asked only,
// briefly; it does not reach others.
func TestClientNetworkFailures(t *testing.T) {
	r, up, _ := newSubnetTest(t, 0)
	up.fail = true
	if _, _, st := askFrom(t, r, "geo.test", "45.67.89.10", nil); st != "servfail" {
		t.Fatal(st)
	}
	up.fail = false
	if a, _, st := askFrom(t, r, "geo.test", "46.1.1.1", nil); st != "miss" || a != "46.1.1.1" {
		t.Fatalf("another network got the failure: %s %s", a, st)
	}
}

// waitAsked waits for the upstream to have been asked n times in all (a
// refresh in the background).
func waitAsked(t *testing.T, up *geoUpstream, n int) {
	t.Helper()
	for i := 0; i < 400 && len(up.sent()) < n; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if got := len(up.sent()); got < n {
		t.Fatalf("upstream asked %d times, want %d", got, n)
	}
}

// TestClientNetworkServeStale: with each client's own network, an
// upstream that stops answering still leaves the answer served stale, as
// without (RFC 8767). Through 2.2.3 the failure was kept for the client's
// network, ahead of the answer for everyone: that client got SERVFAIL, and
// once the failure expired it still came first, so the answer was never
// served stale to that network again.
func TestClientNetworkServeStale(t *testing.T) {
	r, up, c := newSubnetTest(t, 0) // answers for everyone (scope 0)
	const client = "45.67.89.10"
	if _, _, st := askFrom(t, r, "geo.test", client, nil); st != "miss" {
		t.Fatal(st)
	}
	c.add(301 * time.Second) // expired (TTL 300), well within serve stale
	up.fail = true
	if a, _, st := askFrom(t, r, "geo.test", client, nil); st != "stale" || a != "45.67.89.1" {
		t.Fatalf("expired: %s %s", a, st)
	}
	waitAsked(t, up, 2) // the refresh, which failed
	time.Sleep(20 * time.Millisecond)
	for i, step := range []time.Duration{0, FailTTL * time.Second, time.Minute} {
		c.add(step)
		if a, _, st := askFrom(t, r, "geo.test", client, nil); st != "stale" || a != "45.67.89.1" {
			t.Fatalf("ask %d after the refresh failed (+%v): %s %s, want the answer served stale", i, step, a, st)
		}
	}
	if a, _, st := askFrom(t, r, "geo.test", "46.1.1.1", nil); st != "stale" || a != "45.67.89.1" {
		t.Fatalf("another network: %s %s", a, st)
	}
}

// TestClientNetworkFailureThenAnswer: a failure kept for a client's network
// (nothing to serve stale then) does not hide the answer for everyone that
// comes later, fresh or stale.
func TestClientNetworkFailureThenAnswer(t *testing.T) {
	r, up, c := newSubnetTest(t, 0)
	up.fail = true
	if _, _, st := askFrom(t, r, "geo.test", "45.67.89.10", nil); st != "servfail" {
		t.Fatal(st)
	}
	up.fail = false
	if a, _, st := askFrom(t, r, "geo.test", "46.1.1.1", nil); st != "miss" || a != "46.1.1.1" {
		t.Fatalf("another network: %s %s", a, st) // kept for everyone (scope 0)
	}
	if a, _, st := askFrom(t, r, "geo.test", "45.67.89.10", nil); st != "hit" || a != "46.1.1.1" {
		t.Fatalf("the failed network, its failure still fresh: %s %s, want the fresh answer for everyone", a, st)
	}
	c.add(301 * time.Second)
	up.fail = true
	if a, _, st := askFrom(t, r, "geo.test", "45.67.89.10", nil); st != "stale" || a != "46.1.1.1" {
		t.Fatalf("the failed network, answer expired: %s %s, want it served stale", a, st)
	}
}

// TestClientNetworkSettings: turning it on, off, or changing the lengths
// clears the cache; what is saved to disk is only what serves everyone,
// and a file saved for another setting is not loaded.
func TestClientNetworkSettings(t *testing.T) {
	r, _, _ := newSubnetTest(t, 24)
	askFrom(t, r, "geo.test", "45.67.89.10", nil)
	s := *r.set.Load()
	s.ClientSubnets = &SubnetPolicy{Bits4: 24, Bits6: 56}
	r.SetSettings(s)
	if _, _, st := askFrom(t, r, "geo.test", "45.67.89.10", nil); st != "hit" {
		t.Fatalf("same lengths: %s", st)
	}
	s.ClientSubnets = &SubnetPolicy{Bits4: 20, Bits6: 56}
	r.SetSettings(s)
	if _, _, st := askFrom(t, r, "geo.test", "45.67.89.10", nil); st != "miss" {
		t.Fatalf("other lengths: %s", st)
	}

	r, up, _ := newSubnetTest(t, 24)
	askFrom(t, r, "scoped.test", "45.67.89.10", nil)
	up.scope = 0
	askFrom(t, r, "global.test", "45.67.89.10", nil)
	askFrom(t, r, "zero.test", "192.168.1.5", nil)
	var buf bytes.Buffer
	if n, err := r.SaveCache(&buf); err != nil || n != 1 {
		t.Fatalf("saved %d (%v), want only the answer for everyone", n, err)
	}
	saved := buf.Bytes()
	r2, _, _ := newSubnetTest(t, 24)
	if n, err := r2.LoadCache(bytes.NewReader(saved)); err != nil || n != 1 {
		t.Fatalf("loaded %d (%v)", n, err)
	}
	if _, _, st := askFrom(t, r2, "global.test", "47.1.1.1", nil); st != "hit" {
		t.Fatalf("loaded answer: %s", st)
	}
	off := New(settings(), &geoUpstream{}, stats.New())
	if n, _ := off.LoadCache(bytes.NewReader(saved)); n != 0 {
		t.Fatalf("a cache saved with clients' networks loaded with them off: %d", n)
	}
}
