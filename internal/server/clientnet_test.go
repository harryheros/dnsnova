package server

import (
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
	"github.com/harryheros/dnsnova/internal/dnstest"
)

// subnetUpstream answers every A query with 198.18.0.1 and, for a query
// with a client subnet, says the answer holds for that /24 (scope 24); it
// records the network each query carried.
type subnetUpstream struct {
	mu    sync.Mutex
	asked []string
}

func serveSubnets(t *testing.T) (*subnetUpstream, string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	u := &subnetUpstream{}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := append([]byte(nil), buf[:n]...)
			q, _, err := m.ParseQuery(req)
			if err != nil {
				continue
			}
			p, ok, _ := m.QueryClientSubnet(req)
			u.mu.Lock()
			if ok {
				u.asked = append(u.asked, p.String())
			} else {
				u.asked = append(u.asked, "")
			}
			u.mu.Unlock()
			resp := m.Answer(req, q, 300, []byte{198, 18, 0, 1})
			if ok {
				o := m.ClientSubnet(p)
				o[7] = 24
				resp = m.AddOptions(resp, o)
			}
			pc.WriteTo(resp, a)
		}
	}()
	return u, pc.LocalAddr().String()
}

func (u *subnetUpstream) sent() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.asked)
}

// With ecs.client_networks, a client's network goes to the upstreams, its
// answer serves that network only, and the status pages say so.
func TestClientNetworks(t *testing.T) {
	up, addr := serveSubnets(t)
	path := filepath.Join(t.TempDir(), "dnsnova.toml")
	writeConfig(t, path, addr, `
[ecs]
client_networks = true
`)
	s := newServer(t, path)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Shutdown)
	udp, _, _, _ := s.Addrs()
	ask := func(opt string) (echo string) {
		t.Helper()
		q := dnstest.Query(5, "geo.example", m.TypeA, true, false)
		if opt != "" {
			q = m.AddOptions(q, m.ClientSubnet(netip.MustParsePrefix(opt)))
		}
		resp, err := udpAsk(t, udp[0], q, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if p := dnstest.Parse(t, resp); p.AN != 1 {
			t.Fatalf("%s: %+v", opt, p)
		}
		if p, scope, ok, _ := m.ClientSubnetScope(resp); ok {
			return p.String() + " " + string(rune('0'+scope/10)) + string(rune('0'+scope%10))
		}
		return ""
	}
	if echo := ask("45.67.89.0/24"); echo != "45.67.89.0/24 24" {
		t.Fatalf("response's option: %q", echo)
	}
	ask("45.67.89.0/24") // the same network: from the cache
	ask("45.67.90.0/24")
	ask("") // from 127.0.0.1: no network
	if got := up.sent(); !slices.Equal(got, []string{"45.67.89.0/24", "45.67.90.0/24", ""}) {
		t.Fatalf("upstream got %q", got)
	}
	if info := s.PublicStatus(); !slices.Equal(info.ClientNetworks, []int{24, 56}) || info.ClientSubnet {
		t.Fatalf("public status: %v %v", info.ClientNetworks, info.ClientSubnet)
	}
}
