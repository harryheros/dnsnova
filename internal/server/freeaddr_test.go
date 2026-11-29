package server

import (
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
)

// freeAddr returns a loopback address whose port is free for both TCP and
// UDP (DDR needs real port numbers in the configuration, and plain DNS
// binds both). A port free for one protocol alone may be held over the
// other by tests running at the same time.
func freeAddr(t *testing.T) string {
	t.Helper()
	return freeAddrOn(t, "127.0.0.1")
}

// picked are the ports freeAddr has handed out in this run: never twice,
// as the first may not be bound yet when the second is asked for.
var picked struct {
	sync.Mutex
	ports map[int]bool
}

// freeAddrOn is freeAddr on host ("" for every address, "::1", ...).
//
// The port comes from outside the range the system hands out by itself.
// One picked by listening on port 0 and closing again could be given to
// any other socket (a connection's local end, another test's listener on
// port 0) before the server under test binds it, and failed tests at
// random with "address already in use". Outside that range, a port is
// only ever taken by an explicit bind.
func freeAddrOn(t *testing.T, host string) string {
	t.Helper()
	lo, hi := portsToPick()
	for range 1000 {
		port := lo + rand.IntN(hi-lo)
		picked.Lock()
		taken := picked.ports[port]
		if !taken {
			if picked.ports == nil {
				picked.ports = map[int]bool{}
			}
			picked.ports[port] = true
		}
		picked.Unlock()
		if taken {
			continue
		}
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue // held by something else
		}
		pc, err := net.ListenPacket("udp", addr)
		ln.Close()
		if err != nil {
			continue // held over UDP
		}
		pc.Close()
		return addr
	}
	t.Fatal("no port free for both TCP and UDP")
	return ""
}

// portsToPick returns where freeAddr picks ports, [lo, hi): below the
// system's ephemeral range, or above it if that leaves more room. Where the
// range is not known, below 32768, under every system's default (Linux
// 32768-60999; 49152-65535 elsewhere).
func portsToPick() (lo, hi int) {
	const least = 10000 // well clear of the ports services use
	elo, ehi, ok := ephemeralPorts()
	switch {
	case !ok:
		return least, 32768
	case elo-least >= 4096:
		return least, elo
	case 65535-ehi >= 4096:
		return ehi + 1, 65536
	}
	return least, 32768 // the whole range is ephemeral: no better choice
}

// ephemeralPorts returns the range of ports the system hands out by
// itself, where it says (Linux).
func ephemeralPorts() (lo, hi int, ok bool) {
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return 0, 0, false
	}
	if _, err := fmt.Sscan(string(b), &lo, &hi); err != nil || lo < 1 || hi > 65535 || lo > hi {
		return 0, 0, false
	}
	return lo, hi, true
}

// TestFreeAddrBothProtocols: the addresses freeAddr hands out are used for
// plain DNS, which binds UDP and TCP on the same port. With many UDP ports
// taken by other tests running at the same time (the recursor's socket pool
// alone opens hundreds), a port that is only free for TCP failed tests at
// random with "address already in use".
func TestFreeAddrBothProtocols(t *testing.T) {
	var held []net.PacketConn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for range 2000 {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			break
		}
		held = append(held, c)
	}
	for range 200 {
		a := freeAddr(t)
		u, err := net.ListenPacket("udp", a)
		if err != nil {
			t.Fatalf("%s is not free for UDP: %v", a, err)
		}
		l, err := net.Listen("tcp", a)
		u.Close()
		if err != nil {
			t.Fatalf("%s is not free for TCP: %v", a, err)
		}
		l.Close()
	}
}

// TestFreeAddrNotHandedOutBySystem: a port from the range the system hands
// out by itself (to a socket bound to port 0, or a connection's local end)
// can be taken by any other socket between freeAddr closing it and the
// server under test binding it: "listen https 127.0.0.1:39675: bind:
// address already in use" in CI. freeAddr's ports lie outside that range,
// and none is handed out twice in a run.
func TestFreeAddrNotHandedOutBySystem(t *testing.T) {
	lo, hi, ok := ephemeralPorts()
	if !ok {
		t.Skip("the system's ephemeral port range is not known here")
	}
	seen := map[string]bool{}
	for range 200 {
		a := freeAddr(t)
		_, p, _ := net.SplitHostPort(a)
		port, _ := strconv.Atoi(p)
		if port >= lo && port <= hi {
			t.Fatalf("%s is in the ephemeral range %d-%d", a, lo, hi)
		}
		if seen[p] {
			t.Fatalf("port %s handed out twice", p)
		}
		seen[p] = true
	}
}
