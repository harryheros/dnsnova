package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/harryheros/dnsnova/internal/admin"
	m "github.com/harryheros/dnsnova/internal/dnsmsg"
)

// Anycast: several nodes announce the same address with BGP, and each
// client reaches the nearest. A node that cannot answer must take its
// route back, or the clients near it get no answers at all. DNSNova checks
// itself every anycast.interval; after anycast.fall failed checks in a row
// it runs the operator's withdraw command (for example
// "birdc disable anycast"), after anycast.rise good ones the announce
// command. A failed command is tried again at the next check.
//
// A check passes when the server reports itself healthy (as /healthz: it
// can resolve) and its own listener answers a query for "localhost", which
// is answered locally, through the same socket clients use: plain DNS over
// UDP, else TCP, else DoT, DoH, DoQ, the first the server listens on.
//
// Every protocol the server listens on is also asked every 30 seconds. One
// that stops answering does not withdraw the route (a fault shared by every
// node, such as an expired certificate, would then withdraw them all and
// take plain DNS down with it): the node is reported degraded instead, on
// the Nodes page, in the metrics and /healthz, and as an alert.
//
// At shutdown the route is withdrawn first, and the server keeps answering
// for anycast.drain while the routers move traffic to other nodes.
//
// The commands come from the file only (never the admin API or a cluster
// primary) and run as the dnsnova user, without a shell.

const (
	anycastAnnounced = "announced"
	anycastWithdrawn = "withdrawn"
)

type anycastState struct {
	mu        sync.Mutex
	state     string // announced or withdrawn ("" before the first command)
	good, bad int
	lastErr   string
	cancel    context.CancelFunc
	done      chan struct{} // the checks have ended (both loops)
	// protocols: the last check of each protocol listened on; checked: when
	protocols map[string]protoCheck
	checked   time.Time
	// testHealth replaces the health check in tests (nil: the real one).
	testHealth func() bool
}

// protoCheck is one protocol's last answer to the check, and since when.
type protoCheck struct {
	ok    bool
	since time.Time
}

// anycastProtoEvery is how often every protocol is checked.
const anycastProtoEvery = 30 * time.Second

// anycastProtocolOrder names the protocols as reported, in this order.
var anycastProtocolOrder = []string{"udp", "tcp", "dot", "doh", "doq"}

// startAnycast starts the checks when [anycast] is enabled. Changes to
// [anycast] enabled apply after a restart; the commands, interval, rise,
// fall and drain are read again at every check.
func (s *Server) startAnycast() {
	st := s.state.Load()
	if st == nil || !st.cfg.Anycast.Enabled {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.any.cancel, s.any.done = cancel, make(chan struct{})
	var loops sync.WaitGroup
	loops.Add(2)
	go func() { loops.Wait(); close(s.any.done) }()
	go func() { // every protocol, for the degraded state
		defer loops.Done()
		for {
			s.anycastProtocols(ctx)
			select {
			case <-ctx.Done():
				return
			case <-time.After(anycastProtoEvery):
			}
		}
	}()
	go func() {
		defer loops.Done()
		// start from a known state: withdrawn until the checks pass
		s.anycastRun(st.cfg.Anycast.Withdraw, anycastWithdrawn)
		for {
			c := s.state.Load().cfg.Anycast
			select {
			case <-ctx.Done():
				return
			case <-time.After(c.Interval):
			}
			s.anycastCheck(ctx)
		}
	}()
}

func (s *Server) anycastCheck(ctx context.Context) {
	c := s.state.Load().cfg.Anycast
	ok := s.anycastHealthy(ctx)
	s.any.mu.Lock()
	if ok {
		s.any.good, s.any.bad = s.any.good+1, 0
	} else {
		s.any.good, s.any.bad = 0, s.any.bad+1
	}
	state, good, bad := s.any.state, s.any.good, s.any.bad
	s.any.mu.Unlock()
	switch {
	case state != anycastAnnounced && good >= c.Rise:
		s.anycastRun(c.Announce, anycastAnnounced)
	case state != anycastWithdrawn && bad >= c.Fall:
		s.anycastRun(c.Withdraw, anycastWithdrawn)
	}
}

// anycastRun runs argv and, if it succeeds, records the new state.
func (s *Server) anycastRun(argv []string, to string) bool {
	if len(argv) == 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
	s.any.mu.Lock()
	defer s.any.mu.Unlock()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		if s.any.lastErr != err.Error()+msg {
			s.Log.Error("anycast: command failed; trying again at the next check", "command", strings.Join(argv, " "), "err", err, "output", msg)
		}
		s.any.lastErr = err.Error() + msg
		return false
	}
	s.any.lastErr = ""
	if s.any.state != to {
		if to == anycastAnnounced {
			s.Log.Info("anycast: route announced", "after_good_checks", s.any.good)
		} else {
			s.Log.Warn("anycast: route withdrawn", "after_failed_checks", s.any.bad)
		}
	}
	s.any.state = to
	return true
}

// anycastHealthy is one check: healthy, and a DNS listener answers.
func (s *Server) anycastHealthy(ctx context.Context) bool {
	s.any.mu.Lock()
	th := s.any.testHealth
	s.any.mu.Unlock()
	if th != nil {
		return th() && probeUDP(ctx, s.probeAddr())
	}
	if status, ok := s.health(); !ok || status == "setup" {
		return false
	}
	if addr := s.probeAddr(); addr.IsValid() {
		return probeUDP(ctx, addr)
	}
	// no plain DNS over UDP: DNS over TCP, else DNS over TLS, HTTPS, QUIC
	for _, kind := range []string{"tcp", "tls"} {
		if addr := s.probeStreamAddr(kind == "tls"); addr.IsValid() {
			return probeStream(ctx, addr, kind == "tls", s.proxyTrusted(addr.Addr()))
		}
	}
	if addr, useTLS, path := s.probeDoHAddr(); addr.IsValid() {
		return probeDoH(ctx, addr, useTLS, path, s.proxyTrusted(addr.Addr()))
	}
	if addr := s.probeDoQAddr(); addr.IsValid() {
		return probeDoQ(ctx, addr)
	}
	return true // no DNS listener to ask: health alone
}

// probeDoHAddr is where to ask over DNS over HTTPS: an HTTPS listener, or
// the plain HTTP one behind a reverse proxy (useTLS false), with the path.
func (s *Server) probeDoHAddr() (addr netip.AddrPort, useTLS bool, path string) {
	st := s.state.Load()
	if st == nil {
		return netip.AddrPort{}, false, ""
	}
	path = st.cfg.DoH.Path
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.https {
		if ap, err := netip.ParseAddrPort(l.ln.Addr().String()); err == nil {
			return loopbackFor(ap), true, path
		}
	}
	if s.doh != nil {
		if ap, err := netip.ParseAddrPort(s.doh.ln.Addr().String()); err == nil {
			return loopbackFor(ap), false, path
		}
	}
	return netip.AddrPort{}, false, ""
}

// probeDoQAddr is where to ask over DNS over QUIC.
func (s *Server) probeDoQAddr() netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.doq {
		if ap, err := netip.ParseAddrPort(l.pc.LocalAddr().String()); err == nil {
			return loopbackFor(ap)
		}
	}
	return netip.AddrPort{}
}

// probeDoH asks the same over DNS over HTTPS (or plain HTTP to the
// listener behind a reverse proxy), with a PROXY header first where the
// listener requires one.
func probeDoH(ctx context.Context, addr netip.AddrPort, useTLS bool, path string, proxy bool) bool {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialProbe(ctx, addr, proxy)
		},
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // our own listener, over loopback
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	_, q := probeQuery()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, scheme+"://"+addr.String()+path, bytes.NewReader(q))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return err == nil && resp.StatusCode == http.StatusOK && probeAnswered(q, b)
}

// probeDoQ asks the same over DNS over QUIC (message ID 0, as RFC 9250
// requires).
func probeDoQ(ctx context.Context, addr netip.AddrPort) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	c, err := quic.DialAddr(ctx, addr.String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13}, //nolint:gosec // our own listener, over loopback
		&quic.Config{HandshakeIdleTimeout: time.Second})
	if err != nil {
		return false
	}
	defer c.CloseWithError(0, "")
	st, err := c.OpenStreamSync(ctx)
	if err != nil {
		return false
	}
	if d, ok := ctx.Deadline(); ok {
		st.SetDeadline(d)
	}
	_, q := probeQuery()
	q[0], q[1] = 0, 0
	if _, err := st.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		return false
	}
	st.Close() // the question is complete
	var lb [2]byte
	if _, err := io.ReadFull(st, lb[:]); err != nil {
		return false
	}
	b := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(st, b); err != nil {
		return false
	}
	return probeAnswered(q, b)
}

// loopbackFor is where to reach a socket bound to ap from the server
// itself: ap, or loopback when it listens on every address.
func loopbackFor(ap netip.AddrPort) netip.AddrPort {
	a := ap.Addr()
	if a.IsUnspecified() {
		a = netip.MustParseAddr("127.0.0.1")
		if ap.Addr().Is6() && !ap.Addr().Is4In6() {
			a = netip.IPv6Loopback()
		}
	}
	return netip.AddrPortFrom(a.Unmap(), ap.Port())
}

// probeAddr is where to send the self-check: the first plain DNS socket,
// on loopback when it listens on every address.
func (s *Server) probeAddr() netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.udp {
		if ap, err := netip.ParseAddrPort(l.conn.LocalAddr().String()); err == nil {
			return loopbackFor(ap)
		}
	}
	return netip.AddrPort{}
}

// probeStreamAddr is the same for DNS over TCP, or over TLS.
func (s *Server) probeStreamAddr(dot bool) netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	ls := s.tcp
	if dot {
		ls = s.dot
	}
	for _, l := range ls {
		if ap, err := netip.ParseAddrPort(l.ln.Addr().String()); err == nil {
			return loopbackFor(ap)
		}
	}
	return netip.AddrPort{}
}

// probeQuery is the self-check's question: localhost/A, which the server
// answers itself.
func probeQuery() (uint16, []byte) {
	id := uint16(time.Now().UnixNano())
	q := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	return id, append(q, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0, 0, 1, 0, 1)
}

// probeAnswered says whether b answers q: a response (QR), with q's ID
// and question, and NOERROR.
func probeAnswered(q, b []byte) bool {
	if len(b) < len(q) || binary.BigEndian.Uint16(b) != binary.BigEndian.Uint16(q) {
		return false
	}
	return b[2]&0x80 != 0 && m.Rcode(b) == m.RcodeNoError &&
		binary.BigEndian.Uint16(b[4:]) == 1 && bytes.EqualFold(b[m.HeaderLen:len(q)], q[m.HeaderLen:])
}

// probeUDP asks addr for localhost/A and expects an answer.
func probeUDP(ctx context.Context, addr netip.AddrPort) bool {
	d := net.Dialer{Timeout: time.Second}
	c, err := d.DialContext(ctx, "udp", addr.String())
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	_, q := probeQuery()
	if _, err := c.Write(q); err != nil {
		return false
	}
	b := make([]byte, 512)
	n, err := c.Read(b)
	return err == nil && probeAnswered(q, b[:n])
}

// probeStream asks the same over TCP, or TLS. Only that the listener
// answers is checked, not whose certificate it shows: it is this server.
// From a load balancer's address (server.proxy_protocol), a PROXY header
// goes first, as the listener requires it there.
func probeStream(ctx context.Context, addr netip.AddrPort, useTLS, proxy bool) bool {
	c, err := dialProbe(ctx, addr, proxy)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if useTLS {
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"dot"}, MinVersion: tls.VersionTLS12}) //nolint:gosec // our own listener, over loopback
		if err := tc.HandshakeContext(ctx); err != nil {
			return false
		}
		c = tc
	}
	_, q := probeQuery()
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		return false
	}
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return false
	}
	b := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(c, b); err != nil {
		return false
	}
	return probeAnswered(q, b)
}

// dialProbe connects to addr over TCP, sending a PROXY header first when
// the listener requires one from this address.
func dialProbe(ctx context.Context, addr netip.AddrPort, proxy bool) (net.Conn, error) {
	d := net.Dialer{Timeout: time.Second}
	c, err := d.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return nil, err
	}
	if proxy {
		fam := "TCP4"
		if addr.Addr().Is6() {
			fam = "TCP6"
		}
		la := netip.MustParseAddrPort(c.LocalAddr().String())
		if _, err := fmt.Fprintf(c, "PROXY %s %s %s %d %d\r\n", fam, la.Addr(), addr.Addr(), la.Port(), addr.Port()); err != nil {
			c.Close()
			return nil, err
		}
	}
	return c, nil
}

// anycastProbes lists the protocols this server listens on, each with its
// check.
func (s *Server) anycastProbes() map[string]func(context.Context) bool {
	out := map[string]func(context.Context) bool{}
	if a := s.probeAddr(); a.IsValid() {
		out["udp"] = func(ctx context.Context) bool { return probeUDP(ctx, a) }
	}
	for _, kind := range []string{"tcp", "dot"} {
		if a := s.probeStreamAddr(kind == "dot"); a.IsValid() {
			useTLS, proxy := kind == "dot", s.proxyTrusted(a.Addr())
			out[kind] = func(ctx context.Context) bool { return probeStream(ctx, a, useTLS, proxy) }
		}
	}
	if a, useTLS, path := s.probeDoHAddr(); a.IsValid() {
		proxy := s.proxyTrusted(a.Addr())
		out["doh"] = func(ctx context.Context) bool { return probeDoH(ctx, a, useTLS, path, proxy) }
	}
	if a := s.probeDoQAddr(); a.IsValid() {
		out["doq"] = func(ctx context.Context) bool { return probeDoQ(ctx, a) }
	}
	return out
}

// anycastProtocols checks every protocol once and records the results; a
// protocol no longer listened on is dropped.
func (s *Server) anycastProtocols(ctx context.Context) {
	probes := s.anycastProbes()
	results := make(map[string]bool, len(probes))
	for _, name := range anycastProtocolOrder {
		if p, ok := probes[name]; ok {
			results[name] = p(ctx)
		}
	}
	if ctx.Err() != nil {
		return
	}
	now := time.Now()
	s.any.mu.Lock()
	defer s.any.mu.Unlock()
	next := make(map[string]protoCheck, len(results))
	for name, ok := range results {
		c, seen := s.any.protocols[name]
		if !seen || c.ok != ok {
			c = protoCheck{ok: ok, since: now}
			if !ok {
				s.Log.Warn("anycast: a protocol stopped answering the check; the route stays announced", "protocol", name)
			} else if seen {
				s.Log.Info("anycast: a protocol answers the check again", "protocol", name)
			}
		}
		next[name] = c
	}
	s.any.protocols, s.any.checked = next, now
}

// AnycastChecks implements admin.Backend: every protocol's last check
// (nil when anycast is off or before the first check).
func (s *Server) AnycastChecks() *admin.AnycastChecks {
	s.any.mu.Lock()
	defer s.any.mu.Unlock()
	if s.any.checked.IsZero() {
		return nil
	}
	out := &admin.AnycastChecks{Checked: s.any.checked, Every: int(anycastProtoEvery / time.Second)}
	for _, name := range anycastProtocolOrder {
		if c, ok := s.any.protocols[name]; ok {
			out.Protocols = append(out.Protocols, admin.ProtocolCheck{Protocol: name, OK: c.ok, Since: c.since})
		}
	}
	return out
}

// anycastDegraded lists the protocols failing their check, in order.
func (s *Server) anycastDegraded() []string {
	s.any.mu.Lock()
	defer s.any.mu.Unlock()
	var out []string
	for _, name := range anycastProtocolOrder {
		if c, ok := s.any.protocols[name]; ok && !c.ok {
			out = append(out, name)
		}
	}
	return out
}

// anycastState is "announced", "withdrawn", or "" when anycast is off.
func (s *Server) anycastState() string {
	s.any.mu.Lock()
	defer s.any.mu.Unlock()
	return s.any.state
}

// anycastDrain withdraws the route before shutdown and waits for the
// routers to move traffic away, while the server still answers.
func (s *Server) anycastDrain() {
	if s.any.cancel == nil {
		return
	}
	s.any.cancel()
	<-s.any.done
	c := s.state.Load().cfg.Anycast
	if s.anycastState() == anycastAnnounced && s.anycastRun(c.Withdraw, anycastWithdrawn) && c.Drain > 0 {
		s.Log.Info("anycast: route withdrawn for shutdown; still answering while traffic moves away", "drain", c.Drain.String())
		time.Sleep(c.Drain)
	}
}
