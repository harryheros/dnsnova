package recursor

import (
	"context"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
)

// Each client's own network (Config.ClientSubnets): the resolver puts it
// in the query given to Exchange; the client's own chain is asked with it,
// and the response says how far the answer holds.

// scopedNet is geoNet whose example.com servers also say, in their own
// client subnet option, how far an answer holds.
type scopedNet struct {
	*geoNet
	scope atomic.Int32 // -1: no option in the reply
}

func (n *scopedNet) send(ctx context.Context, addr netip.AddrPort, q []byte, tcp bool) ([]byte, error) {
	resp, err := n.geoNet.send(ctx, addr, q, tcp)
	a := addr.Addr()
	sent := ecsOf(q)
	if err != nil || sent == nil || (a != exA && a != ex2A) || n.scope.Load() < 0 {
		return resp, err
	}
	msg, err := parseMessage(resp)
	if err != nil {
		return resp, nil
	}
	o := append([]byte(nil), sent...)
	o[7] = byte(n.scope.Load())
	return buildMessage(msg.id, msg.flags, msg.qname, msg.qtype, msg.answer, msg.authority, msg.additional, true, false, o), nil
}

func newClientNets(t *testing.T, scope int32) (*Recursor, *scopedNet) {
	t.Helper()
	n := &scopedNet{geoNet: &geoNet{fakeNet: world()}}
	n.scope.Store(scope)
	r := newTest(t, n.fakeNet, false)
	r.send = n.send
	cfg := *r.cfg.Load()
	cfg.ClientSubnets = true
	r.SetConfig(cfg)
	return r, n
}

// askNet asks as the resolver does for a client of network p: the network
// in the query's own option. It returns the addresses, and the response's
// option (network and scope; ok false without one).
func askNet(t *testing.T, r *Recursor, name string, p netip.Prefix) ([]string, netip.Prefix, int, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	q := buildQuery(79, dotted(name), m.TypeA, true, m.ClientSubnet(p))
	q[2] |= 1
	resp, err := r.Exchange(ctx, q)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	got, scope, ok, err := m.ClientSubnetScope(resp)
	if err != nil {
		t.Fatalf("response's option: %v", err)
	}
	msg, err := parseMessage(resp)
	if err != nil {
		t.Fatal(err)
	}
	return addrs(msg), got, scope, ok
}

// TestClientNetworksChain: the name's own servers are asked with the
// client's network, the root and top-level domain servers are not, the
// answer for the network says its scope and stays out of the shared cache.
func TestClientNetworksChain(t *testing.T) {
	r, n := newClientNets(t, 24)
	got, p, scope, ok := askNet(t, r, "www.example.com", cnNet)
	if !slices.Equal(got, []string{"192.0.2.99"}) {
		t.Fatalf("answer for the network: %v", got)
	}
	if !ok || p != cnNet || scope != 24 {
		t.Fatalf("response's option: %v %s scope %d", ok, p, scope)
	}
	for _, a := range []netip.Addr{rootA, comA} {
		n.servers[a].ecs.Range(func(k, v any) bool {
			t.Errorf("the client's network went to %s with %s", a, k)
			return true
		})
	}
	if n.withECS == 0 {
		t.Fatal("example.com's servers were not asked with the network")
	}
	// not in the shared cache, either way
	if got := addrs(ask(t, r, "www.example.com", m.TypeA)); !slices.Equal(got, []string{"198.51.100.1"}) {
		t.Fatalf("a client without a network got %v", got)
	}
	asked := n.asked
	if got, _, _, _ := askNet(t, r, "www.example.com", cnNet); !slices.Equal(got, []string{"192.0.2.99"}) || n.asked != asked+1 {
		t.Fatalf("again for the network: %v, %d questions (want 1: the answer is not shared, the delegation is)", got, n.asked-asked)
	}
}

// TestClientNetworksScopeZero: an answer for every network says scope 0,
// as does one from a server that sends no option back.
func TestClientNetworksScopeZero(t *testing.T) {
	for _, s := range []int32{0, -1} {
		r, _ := newClientNets(t, s)
		_, p, scope, ok := askNet(t, r, "www.example.com", cnNet)
		if !ok || p != cnNet || scope != 0 {
			t.Errorf("server scope %d: response's option %v %s scope %d", s, ok, p, scope)
		}
	}
}

// TestClientNetworksOnTheWay: the lookups made on the way (here the
// address of glueless.com's name server) carry no client network: they
// are every client's, and go into the shared cache.
func TestClientNetworksOnTheWay(t *testing.T) {
	r, n := newClientNets(t, 24)
	if got, _, _, _ := askNet(t, r, "www.glueless.com", cnNet); !slices.Equal(got, []string{"198.51.100.2"}) {
		t.Fatalf("got %v", got)
	}
	if v, ok := n.servers[hostA].ecs.Load("www.glueless.com. 1"); !ok || v != string(m.ClientSubnet(cnNet)) {
		t.Fatalf("the name's own server got %x", v)
	}
	for _, a := range []netip.Addr{orgA, hostA} {
		if _, ok := n.servers[a].ecs.Load("ns.host.org. 1"); ok {
			t.Errorf("the name server's address was asked of %s with the client's network", a)
		}
	}
}

// TestClientNetworksBareQuery: a query without an option (a client
// without a network) is asked as any other: no option, shared cache.
func TestClientNetworksBareQuery(t *testing.T) {
	r, n := newClientNets(t, 24)
	if got := addrs(ask(t, r, "www.example.com", m.TypeA)); !slices.Equal(got, []string{"198.51.100.1"}) {
		t.Fatalf("got %v", got)
	}
	if n.withECS != 0 {
		t.Fatal("a client subnet was sent for a query without one")
	}
	asked := n.asked
	ask(t, r, "www.example.com", m.TypeA)
	if n.asked != asked {
		t.Fatal("not answered from the shared cache")
	}
}

// TestClientNetworksTailoredReferral: a referral made for the client's
// network (scope above 0) is that lookup's alone; one for every network is
// kept as usual.
func TestClientNetworksTailoredReferral(t *testing.T) {
	for _, scope := range []byte{24, 0} {
		g := locNet()
		r := newTest(t, g.fakeNet, false)
		r.send = func(ctx context.Context, addr netip.AddrPort, q []byte, tcp bool) ([]byte, error) {
			resp, err := g.send(ctx, addr, q, tcp)
			sent := ecsOf(q)
			if err != nil || sent == nil || addr.Addr() != twoA {
				return resp, err
			}
			msg, err := parseMessage(resp)
			if err != nil {
				return resp, nil
			}
			o := append([]byte(nil), sent...)
			o[7] = scope
			return buildMessage(msg.id, msg.flags, msg.qname, msg.qtype, msg.answer, msg.authority, msg.additional, true, false, o), nil
		}
		cfg := *r.cfg.Load()
		cfg.ClientSubnets = true
		r.SetConfig(cfg)
		got, _, gotScope, _ := askNet(t, r, "e.x.two.net", cnNet)
		if !slices.Equal(got, []string{"198.51.100.10"}) || gotScope != int(scope) {
			t.Fatalf("scope %d: %v, response scope %d", scope, got, gotScope)
		}
		_, _, kept := r.delegs.get(dotted("x.two.net"))
		if kept != (scope == 0) {
			t.Errorf("referral with scope %d kept as shared: %v", scope, kept)
		}
	}
}

// TestClientNetworksOff: without ClientSubnets, a query's own option is
// not looked at (as before): no client network goes out.
func TestClientNetworksOff(t *testing.T) {
	n := &scopedNet{geoNet: &geoNet{fakeNet: world()}}
	r := newTest(t, n.fakeNet, false)
	r.send = n.send
	if got, _, _, ok := askNet(t, r, "www.example.com", cnNet); !slices.Equal(got, []string{"198.51.100.1"}) || ok || n.withECS != 0 {
		t.Fatalf("off: %v, option back %v, %d questions with a network", got, ok, n.withECS)
	}
}

// TestNetworkAnswerValidatedNotShared: an answer validated for one
// network's lookup (a client's own network, or ecs.client_path) stays out
// of the shared cache too, positive or negative: validation kept what it
// had checked for everyone.
func TestNetworkAnswerValidatedNotShared(t *testing.T) {
	for _, via := range []string{"client network", "client path"} {
		r, _ := newSignedTest(t)
		cfg := *r.cfg.Load()
		cfg.ClientSubnets = true
		r.SetConfig(cfg)
		for _, name := range []string{"www.ed.com", "nope.ed.com"} {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			ecs := m.ClientSubnet(netip.MustParsePrefix("45.67.89.0/24"))
			q := buildQuery(9, dotted(name), m.TypeA, true, nil)
			var err error
			if via == "client network" {
				q = buildQuery(9, dotted(name), m.TypeA, true, ecs)
				q[2] |= 1
				_, err = r.Exchange(ctx, q)
			} else {
				q[2] |= 1
				_, err = r.ExchangeSubnet(ctx, q, ecs)
			}
			cancel()
			if err != nil {
				t.Fatalf("%s, %s: %v", via, name, err)
			}
		}
		if _, _, ok := r.sets.get(tkey(dotted("www.ed.com"), m.TypeA)); ok {
			t.Errorf("%s: the validated answer went into the shared cache", via)
		}
		for _, k := range []string{tkey(dotted("nope.ed.com"), 0), tkey(dotted("nope.ed.com"), m.TypeA)} {
			if _, _, ok := r.negs.get(k); ok {
				t.Errorf("%s: the validated denial went into the shared cache", via)
			}
		}
	}
}
