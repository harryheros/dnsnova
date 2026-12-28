package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/harryheros/dnsnova/internal/config"
	"github.com/harryheros/dnsnova/internal/cookie"
	m "github.com/harryheros/dnsnova/internal/dnsmsg"
	"github.com/harryheros/dnsnova/internal/dnstap"
	"github.com/harryheros/dnsnova/internal/guard"
	"github.com/harryheros/dnsnova/internal/insight"
	"github.com/harryheros/dnsnova/internal/proxyproto"
	"github.com/harryheros/dnsnova/internal/resolver"
	"github.com/harryheros/dnsnova/internal/stats"
	"github.com/harryheros/dnsnova/internal/upstream"
)

// ---- UDP ----

// udpListener serves one address. On Linux it has one socket per CPU core
// (up to 16) sharing the address with SO_REUSEPORT, so the kernel spreads
// queries across cores; each socket has its own reader. An answer always
// leaves through the socket its query came in on.
type udpListener struct {
	key     string         // the address as configured, to tell which service it is
	zone    string         // interface name when key is a scoped IPv6 address
	ifIndex int            // interface index when opened
	conn    *net.UDPConn   // the first socket (for its address)
	conns   []*net.UDPConn // every socket, conn included
	wg      sync.WaitGroup
}

// udpSockets is how many sockets listenUDP opens per address.
func udpSockets() int {
	if !canReusePort {
		return 1
	}
	return min(max(runtime.NumCPU(), 1), 16)
}

// dnsListenConfig binds DNS listeners (plain, DoT, DoQ, DoH): an address
// not on this machine yet is bound anyway (freeBind). MPTCP is disabled so
// Linux preserves IPv6 link-local interface zones on accepted TCP sockets.
func dnsListenConfig(reuse bool) net.ListenConfig {
	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		if err := freeBind(network, address, c); err != nil {
			return err
		}
		if reuse {
			return reusePort(network, address, c)
		}
		return nil
	}}
	lc.SetMultipathTCP(false)
	return lc
}

func (s *Server) listenUDP(addr string) (*udpListener, error) {
	n := udpSockets()
	lc := dnsListenConfig(n > 1)
	bindAddr, zone, ifIdx := resolveListenAddr(addr)
	l := &udpListener{key: addr, zone: zone, ifIndex: ifIdx}
	bind := bindAddr
	for i := 0; i < n; i++ {
		pc, err := lc.ListenPacket(context.Background(), "udp", bind)
		if err != nil {
			for _, c := range l.conns {
				c.Close()
			}
			return nil, err
		}
		c := pc.(*net.UDPConn)
		c.SetReadBuffer(udpBuffer)
		c.SetWriteBuffer(udpBuffer)
		if got, err := granted(c); err == nil {
			if msg := shortBuffer(got, udpBuffer); msg != "" {
				bufferWarned.Do(func() { s.Log.Warn(msg) })
			}
		}
		if i == 0 {
			l.conn = c
			// Keep bindAddr's numeric zone for sockets 1..n-1 instead of
			// c.LocalAddr().String(), which Go formats through its 60s zoneCache.
			bind = withPort(bindAddr, c.LocalAddr().(*net.UDPAddr).Port)
		}
		l.conns = append(l.conns, c)
	}
	// Readers per socket: with one socket, several readers share it.
	readers := 2
	if n == 1 {
		readers = max(runtime.NumCPU(), 2)
	}
	for _, c := range l.conns {
		for range readers {
			l.wg.Add(1)
			go s.serveUDP(l, c)
		}
	}
	s.Log.Info("listening", "proto", "udp", "addr", l.conn.LocalAddr().String(), "sockets", n)
	return l, nil
}

func (l *udpListener) close() {
	for _, c := range l.conns {
		c.Close()
	}
	l.wg.Wait()
}

func (s *Server) serveUDP(l *udpListener, conn *net.UDPConn) {
	defer l.wg.Done()
	if bc := newBatchConn(conn); bc != nil {
		s.serveUDPBatch(l, conn, bc)
		return
	}
	buf := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if isClosed(err) {
				return
			}
			continue
		}
		if resp := s.udpPacket(l, conn, buf[:n], addr); resp != nil {
			conn.WriteToUDPAddrPort(resp, addr)
		}
	}
}

// udpPacket handles one datagram and returns the answer to send now, or
// nil: none (refused, rate limited, malformed), or one that a goroutine
// sends later, when an upstream had to be asked.
func (s *Server) udpPacket(l *udpListener, conn *net.UDPConn, payload []byte, addr netip.AddrPort) []byte {
	if len(payload) < m.HeaderLen {
		return nil
	}
	s.Stats.Queries[stats.UDP].Add(1)
	st := s.state.Load()
	ip := addr.Addr().Unmap()
	if guard.ACL(st.cfg.Server.ProxyProtocol).Contains(ip) {
		// from a load balancer: a PROXY v2 header gives the client;
		// the answer goes back to the balancer, without a header
		h, hn, err := proxyproto.ParseV2(payload)
		if err != nil || len(payload)-hn < m.HeaderLen {
			s.Stats.Rejected[stats.RejectMalformed].Add(1)
			return nil
		}
		if !h.Local {
			ip = h.Source.Addr().Unmap()
		}
		payload = payload[hn:]
	}
	if v := st.guard.Admit(ip); v != guard.Allow {
		s.reject(v, ip) // never answer over UDP: that is what an attacker wants
		return nil
	}
	// Most queries are answered from the cache: do that right here, and
	// start a goroutine only for those that must wait for an upstream.
	start := time.Now()
	filtered := st.filterPlain(l.key)
	if res, ok := s.resolveCached(payload, ip, true, "udp", filtered); ok {
		return s.udpAnswer(st, ip, payload, res, start)
	}
	select {
	case s.udpInflight <- struct{}{}:
	default:
		s.Stats.Rejected[stats.RejectOverload].Add(1)
		return nil
	}
	pkt := bytes.Clone(payload)
	s.wg.Add(1)
	s.dispatch(func() {
		defer func() { <-s.udpInflight; s.wg.Done() }()
		if resp := s.udpAnswer(st, ip, pkt, s.resolve(pkt, ip, true, "udp", filtered), start); resp != nil {
			conn.WriteToUDPAddrPort(resp, addr)
		}
	})
	return nil
}

// dispatch runs job on an idle worker, or a new one. Workers stay for a
// while after their job, so the goroutine stacks that deep lookups grow are
// reused instead of grown again for every query (about a tenth of the CPU
// time when resolving from the root).
func (s *Server) dispatch(job func()) {
	select {
	case s.jobs <- job:
	default:
		go s.worker(job)
	}
}

func (s *Server) worker(job func()) {
	idle := time.NewTimer(workerIdle)
	defer idle.Stop()
	for {
		job()
		idle.Reset(workerIdle)
		select {
		case job = <-s.jobs:
		case <-idle.C:
			return
		case <-s.ctx.Done():
			return
		}
	}
}

const workerIdle = 20 * time.Second

// udpAnswer applies response rate limiting to one UDP answer and returns
// what to send (nil: nothing).
//
// RRL exists because a UDP source address can be forged, to aim answers at
// a victim. A client that returned a valid DNS Cookie (RFC 7873) has shown
// it receives answers at its address, so it is not limited this way; nor
// is one at a private or link-local address (guard.RRL.Check). When
// RRL slips, a client that sent a cookie gets BADCOOKIE with a fresh server
// cookie instead of a truncated answer: it asks again over UDP with the
// cookie, which then passes, rather than falling back to TCP.
func (s *Server) udpAnswer(st *state, ip netip.Addr, pkt []byte, res resolver.Result, start time.Time) []byte {
	if res.Resp == nil {
		return nil
	}
	resp := res.Resp
	verdict := guard.Send
	if res.Cookie != cookie.Good {
		verdict = st.guard.RRL.Check(ip, res.Q.Name, res.Q.Type, m.Rcode(resp))
	}
	switch verdict {
	case guard.Drop:
		s.Stats.Rejected[stats.RejectRRLDrop].Add(1)
		s.Limited.Add(insight.NetworkOf(ip).String(), ip)
		return nil
	case guard.Slip:
		s.Stats.Rejected[stats.RejectRRLSlip].Add(1)
		s.Limited.Add(insight.NetworkOf(ip).String(), ip)
		if res.CookieOpt != nil {
			s.Stats.BadCookies.Add(1)
			resp = m.AddOptions(m.ErrorResponse(pkt, res.Q, m.RcodeBadCookie), res.CookieOpt)
		} else {
			resp = m.Truncated(pkt, res.Q, m.Rcode(resp))
		}
	}
	s.logQuery(st, ip, "udp", pkt, res, start) // before sending: a client may read the log as soon as it has its answer
	return resp
}

func (s *Server) reject(v guard.Verdict, ip netip.Addr) {
	switch v {
	case guard.DenyACL:
		s.Stats.Rejected[stats.RejectACL].Add(1)
		return // not a limit: private mode refuses these by design
	case guard.DenyClient:
		s.Stats.Rejected[stats.RejectClientLimit].Add(1)
	case guard.DenyNetwork:
		s.Stats.Rejected[stats.RejectNetworkLimit].Add(1)
	case guard.DenyGlobal:
		s.Stats.Rejected[stats.RejectGlobalLimit].Add(1)
		return // everyone is limited; no network stands out
	}
	s.Limited.Add(insight.NetworkOf(ip).String(), ip)
}

// logQuery counts an answered query for the domain lists and records it
// in the query log while it runs, and in the archive (on disk) when
// log.query_days is set.
func (s *Server) logQuery(st *state, ip netip.Addr, proto string, req []byte, res resolver.Result, start time.Time) {
	if res.Q == nil || res.Resp == nil {
		return
	}
	name := m.NameString(res.Q.Name)
	rc := m.Rcode(res.Resp)
	d := insight.Domain(name)
	s.Domains.Add(d, ip)
	// Not Found: names that do not exist, not names a filter blocked
	if rc == m.RcodeNXDomain && res.Source != stats.SourceBlocked {
		s.NXDomains.Add(d, ip)
	}
	if s.Clients.On() {
		qname := strings.ToLower(strings.TrimSuffix(name, "."))
		s.Clients.Record(ip, res.Group, qname, res.Source == stats.SourceBlocked, res.BlockedByCNAME, res.BlockedByGroup, start)
	}
	newDomain := s.observeNOD(d, name, ip, res)
	if s.Tap.On() {
		s.Tap.Add(dnstap.Event{Proto: proto, Client: netip.AddrPortFrom(ip, 0), Query: req, Response: res.Resp, Start: start, End: time.Now()})
	}
	live, kept := s.QLog.On(), s.QArchive.On()
	if !live && !kept {
		return
	}
	q := insight.Query{
		Time: start, Proto: proto, Name: strings.ToLower(strings.TrimSuffix(name, ".")),
		Type: m.TypeString(res.Q.Type), Rcode: m.RcodeString(rc), Source: blockedSource(res), Filtered: res.Filtered, Group: res.Group, NewDomain: newDomain,
		MS: float64(time.Since(start).Microseconds()) / 1000,
	}
	if live {
		s.QLog.Add(q, ip)
	}
	if kept {
		s.QArchive.Add(q, ip)
	}
}

// blockedSource names where an answer came from for the query log; a
// block by a client group's own rule is told apart from the block lists.
func blockedSource(res resolver.Result) string {
	if res.BlockedByGroup {
		return "blocked (group)"
	}
	if res.Rebinding {
		return "blocked (rebinding)"
	}
	return stats.SourceName(res.Source)
}

// ---- TCP (pipelined queries are answered concurrently) ----

type tcpListener struct {
	key     string // the address as configured
	zone    string
	ifIndex int
	proto   int
	ln      net.Listener
	wg      sync.WaitGroup
	mu      sync.Mutex
	conns   map[net.Conn]struct{}
}

// listenTCP serves length-prefixed DNS over TCP, or over TLS (DoT) when
// tlsConf is set.
func (s *Server) listenTCP(addr string, tlsConf *tls.Config, proto int, name string) (*tcpListener, error) {
	bindAddr, zone, ifIdx := resolveListenAddr(addr)
	lc := dnsListenConfig(false)
	raw, err := lc.Listen(context.Background(), "tcp", bindAddr)
	if err != nil {
		return nil, err
	}
	var ln net.Listener = s.proxyListener(raw) // before TLS: the header comes first
	if tlsConf != nil {
		ln = tls.NewListener(ln, tlsConf)
	}
	l := &tcpListener{key: addr, zone: zone, ifIndex: ifIdx, proto: proto, ln: ln, conns: map[net.Conn]struct{}{}}
	l.wg.Add(1)
	go s.serveTCP(l)
	s.Log.Info("listening", "proto", name, "addr", ln.Addr().String())
	return l, nil
}

func (l *tcpListener) close() {
	l.ln.Close()
	l.mu.Lock()
	for c := range l.conns {
		c.Close()
	}
	l.mu.Unlock()
	l.wg.Wait()
}

func (s *Server) serveTCP(l *tcpListener) {
	defer l.wg.Done()
	for {
		c, err := l.ln.Accept()
		if err != nil {
			if isClosed(err) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		st := s.state.Load()
		ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
		if err != nil {
			c.Close()
			continue
		}
		ip := ap.Addr().Unmap()
		done, ok := s.admitTCP(ip, true, true)
		if !ok {
			c.Close()
			continue
		}
		l.mu.Lock()
		l.conns[c] = struct{}{}
		l.mu.Unlock()
		l.wg.Add(1)
		go func() {
			defer func() {
				l.mu.Lock()
				delete(l.conns, c)
				l.mu.Unlock()
				done()
				l.wg.Done()
			}()
			s.serveTCPConn(c, ip, l.key, l.proto, st.cfg.Limits.TCPPipeline, st.cfg.Limits.TCPIdleTimeout)
		}()
	}
}

func (s *Server) serveTCPConn(c net.Conn, ip netip.Addr, key string, proto, pipeline int, idle time.Duration) {
	name := "tcp"
	// Which service: plain DNS by the address it came to, DoT by the name
	// the client asked for in the TLS handshake (SNI).
	filtered := func(st *state) bool { return st.filterPlain(key) }
	if proto == stats.DoT {
		name = "dot"
		// the TLS handshake must finish within the idle timeout too
		c.SetDeadline(time.Now().Add(idle))
		if err := c.(*tls.Conn).Handshake(); err != nil {
			c.Close()
			return
		}
		c.SetDeadline(time.Time{})
		sni := c.(*tls.Conn).ConnectionState().ServerName
		filtered = func(st *state) bool { return st.filterName(sni) }
	}
	var wmu sync.Mutex
	var wg sync.WaitGroup
	inflight := make(chan struct{}, pipeline)
	defer func() {
		wg.Wait()
		c.Close()
	}()
	for {
		c.SetReadDeadline(time.Now().Add(idle))
		var lb [2]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(lb[:]))
		if n < m.HeaderLen {
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(c, msg); err != nil {
			return
		}
		s.Stats.Queries[proto].Add(1)
		st := s.state.Load()
		if v := st.guard.Admit(ip); v != guard.Allow {
			s.reject(v, ip)
			if v == guard.DenyACL {
				return
			}
			if q, _, err := m.ParseQuery(msg); err == nil {
				writeTCP(c, &wmu, m.ErrorResponse(msg, q, m.RcodeRefused))
			}
			continue
		}
		inflight <- struct{}{} // back-pressure: at most `pipeline` queries at once
		wg.Add(1)
		go func() {
			defer func() { <-inflight; wg.Done() }()
			start := time.Now()
			res := s.resolve(msg, ip, false, name, filtered(st))
			if res.Resp != nil {
				s.logQuery(st, ip, name, msg, res, start)
				writeTCP(c, &wmu, res.Resp)
			}
		}()
	}
}

func writeTCP(c net.Conn, mu *sync.Mutex, resp []byte) {
	buf := make([]byte, 2+len(resp))
	binary.BigEndian.PutUint16(buf, uint16(len(resp)))
	copy(buf[2:], resp)
	mu.Lock()
	defer mu.Unlock()
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(buf); err != nil {
		c.Close() // a client that stops reading gets disconnected
	}
}

// ---- HTTP listeners (DoH behind a reverse proxy, metrics) ----

type httpListener struct {
	addr, path string
	zone       string
	ifIndex    int
	ln         net.Listener
	srv        *http.Server
	done       chan struct{}
	h3         *quicListener // HTTP/3 on the same address over UDP, if enabled
}

// reusable reports whether l still matches addr and path and its scoped
// interface (if any) has not been recreated.
func (l *httpListener) reusable(addr, path string) bool {
	return l != nil && l.addr == addr && l.path == path && !zoneStale(l.zone, l.ifIndex)
}

// listenHTTP serves h on addr: plain HTTP, or HTTPS with HTTP/2 when
// tlsConf is set.
func (s *Server) listenHTTP(addr, path string, h http.Handler, tlsConf *tls.Config) (*httpListener, error) {
	bindAddr, zone, ifIdx := resolveListenAddr(addr)
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	ln, err := lc.Listen(context.Background(), "tcp", bindAddr)
	if err != nil {
		return nil, err
	}
	l := s.serveHTTP(ln, addr, path, h, tlsConf)
	l.zone, l.ifIndex = zone, ifIdx
	return l, nil
}

func (s *Server) serveHTTP(ln net.Listener, addr, path string, h http.Handler, tlsConf *tls.Config) *httpListener {
	if path != "" {
		h = s.dohMux(path, h)
		// DoH connections count like TCP and DoT ones; directly from
		// clients (HTTPS), the per-client limit applies too.
		if tlsConf != nil {
			ln = s.proxyListener(ln) // DoH over HTTPS: the header comes before TLS
		}
		ln = admitListener{Listener: ln, s: s, direct: tlsConf != nil}
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	proto := "http"
	done := make(chan struct{})
	if tlsConf != nil {
		proto = "https"
		srv.TLSConfig = tlsConf
		go func() {
			defer close(done)
			_ = srv.ServeTLS(ln, "", "") // ServeTLS enables HTTP/2
		}()
	} else {
		go func() {
			defer close(done)
			_ = srv.Serve(ln)
		}()
	}
	s.Log.Info("listening", "proto", proto, "addr", ln.Addr().String(), "path", path)
	return &httpListener{addr: addr, path: path, ln: ln, srv: srv, done: done}
}

// listenHTTPS serves h over HTTPS on TCP addr and, when h3Conf is set, over
// HTTP/3 on the same address and port over UDP. HTTP/1.1 and HTTP/2
// responses then advertise HTTP/3 with Alt-Svc.
func (s *Server) listenHTTPS(addr, path string, h http.Handler, tlsConf, h3Conf *tls.Config) (*httpListener, error) {
	if h3Conf == nil {
		return s.listenHTTP(addr, path, h, tlsConf)
	}
	// Bind TCP first: with port 0 (tests) UDP must use the port TCP got.
	bindAddr, zone, ifIdx := resolveListenAddr(addr)
	lc := dnsListenConfig(false)
	ln, err := lc.Listen(context.Background(), "tcp", bindAddr)
	if err != nil {
		return nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	q, err := s.listenH3(withPort(bindAddr, port), path, h, h3Conf)
	if err != nil {
		ln.Close()
		return nil, fmt.Errorf("http3 (udp): %w (set doh.http3 = false to serve HTTP/1.1 and HTTP/2 only)", err)
	}
	altSvc := fmt.Sprintf(`h3=":%d"; ma=86400`, port)
	withAltSvc := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", altSvc)
		h.ServeHTTP(w, r)
	})
	l := s.serveHTTP(ln, addr, path, withAltSvc, tlsConf)
	l.zone, l.ifIndex = zone, ifIdx
	l.h3 = q
	return l, nil
}

func (l *httpListener) close() {
	// Release the underlying listener socket before Shutdown so a rollback
	// reopening the same address never races with Serve/ServeTLS registration.
	_ = l.ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = l.srv.Shutdown(ctx)
	if l.done != nil {
		<-l.done
	}
	if l.h3 != nil {
		l.h3.close()
	}
}

// clientIP returns the real client address. X-Real-IP (or the last
// X-Forwarded-For entry) is trusted only from configured proxies.
func clientIP(r *http.Request, trusted []netip.Prefix) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	ip := ap.Addr().Unmap()
	if !guard.ACL(trusted).Contains(ip) {
		return ip
	}
	if v := strings.TrimSpace(r.Header.Get("X-Real-IP")); v != "" {
		if a, err := netip.ParseAddr(v); err == nil {
			return a.Unmap()
		}
	}
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		parts := strings.Split(v, ",")
		if a, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])); err == nil {
			return a.Unmap()
		}
	}
	return ip
}

func (s *Server) handleDoH(w http.ResponseWriter, r *http.Request) {
	var msg []byte
	var err error
	switch r.Method {
	case http.MethodGet:
		d := strings.TrimRight(r.URL.Query().Get("dns"), "=")
		if msg, err = base64.RawURLEncoding.DecodeString(d); err != nil {
			http.Error(w, "invalid dns parameter", http.StatusBadRequest)
			return
		}
	case http.MethodPost:
		if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/dns-message" {
			http.Error(w, "unsupported content type", http.StatusUnsupportedMediaType)
			return
		}
		// A DNS message is at most 65535 bytes: refuse a longer body rather
		// than answering a cut-off copy of it.
		if msg, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 65535)); err != nil {
			var tooLong *http.MaxBytesError
			if errors.As(err, &tooLong) {
				http.Error(w, "message too long", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if len(msg) < m.HeaderLen {
		http.Error(w, "message too short", http.StatusBadRequest)
		return
	}
	proto, name := stats.DoH, "doh"
	if r.ProtoMajor == 3 {
		proto, name = stats.DoH3, "doh3"
	}
	s.Stats.Queries[proto].Add(1)
	st := s.state.Load()
	ip := clientIP(r, st.cfg.DoH.TrustedProxies)
	switch v := st.guard.Admit(ip); v {
	case guard.Allow:
	case guard.DenyACL:
		s.reject(v, ip)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	default:
		s.reject(v, ip)
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	if p := st.cfg.ECS.ClientPath; p != "" && r.URL.Path == p && st.cfg.Recursion.Enabled {
		s.handleSubnetDoH(w, r, msg, st.cfg)
		return
	}
	if p := measurePrefix(st.cfg); p != "" && strings.HasPrefix(r.URL.Path, p) {
		s.handleExitDoH(w, r, msg, st.cfg)
		return
	}
	start := time.Now()
	sni := ""
	if r.TLS != nil {
		sni = r.TLS.ServerName
	}
	res := s.resolve(msg, ip, false, name, st.filterDoH(r.URL.Path, r.Host, sni))
	if res.Resp == nil {
		http.Error(w, "malformed dns message", http.StatusBadRequest)
		return
	}
	s.logQuery(st, ip, name, msg, res, start)
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", fmt.Sprintf("max-age=%d", m.ResponseMinTTL(res.Resp)))
	w.Write(res.Resp)
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	s.Stats.WritePrometheus(w)
	pos, neg := s.res.CacheCounts()
	fmt.Fprintf(w, "# TYPE dnsnova_cache_entries gauge\n")
	fmt.Fprintf(w, "dnsnova_cache_entries{kind=\"positive\"} %d\n", pos)
	fmt.Fprintf(w, "dnsnova_cache_entries{kind=\"negative\"} %d\n", neg)
	fmt.Fprintf(w, "# TYPE dnsnova_tcp_connections gauge\ndnsnova_tcp_connections %d\n", s.tcpConns.Load())
	fmt.Fprintf(w, "# TYPE dnsnova_quic_connections gauge\ndnsnova_quic_connections %d\n", s.quicConns.Load())
	st := s.state.Load()
	if st.cfg.Anycast.Enabled {
		announced := 0
		if s.anycastState() == anycastAnnounced {
			announced = 1
		}
		fmt.Fprintf(w, "# HELP dnsnova_anycast_announced 1 while this node announces its anycast route.\n# TYPE dnsnova_anycast_announced gauge\ndnsnova_anycast_announced %d\n", announced)
		if ch := s.AnycastChecks(); ch != nil {
			fmt.Fprintf(w, "# HELP dnsnova_anycast_protocol_up 1 while the protocol answers this node's own check (every 30 seconds).\n# TYPE dnsnova_anycast_protocol_up gauge\n")
			for _, p := range ch.Protocols {
				fmt.Fprintf(w, "dnsnova_anycast_protocol_up{protocol=%q} %d\n", p.Protocol, map[bool]int{false: 0, true: 1}[p.OK])
			}
		}
	}
	fmt.Fprintf(w, "# TYPE dnsnova_upstream_queries_total counter\n")
	for _, u := range st.group.Members() {
		fmt.Fprintf(w, "dnsnova_upstream_queries_total{upstream=%q,role=%q} %d\n", u.U.String(), memberRole(u, st.cfg), u.Queries())
	}
	fmt.Fprintf(w, "# TYPE dnsnova_upstream_errors_total counter\n")
	for _, u := range st.group.Members() {
		fmt.Fprintf(w, "dnsnova_upstream_errors_total{upstream=%q,role=%q} %d\n", u.U.String(), memberRole(u, st.cfg), u.Errors())
	}
	fmt.Fprintf(w, "# TYPE dnsnova_upstream_latency_seconds gauge\n")
	for _, u := range st.group.Members() {
		fmt.Fprintf(w, "dnsnova_upstream_latency_seconds{upstream=%q,role=%q} %.6f\n", u.U.String(), memberRole(u, st.cfg), u.Latency().Seconds())
	}
	fmt.Fprintf(w, "# TYPE dnsnova_upstream_healthy gauge\n")
	for _, u := range st.group.Members() {
		h := 0
		if u.Healthy() {
			h = 1
		}
		fmt.Fprintf(w, "dnsnova_upstream_healthy{upstream=%q,role=%q} %d\n", u.U.String(), memberRole(u, st.cfg), h)
	}
	s.writeRecursionMetrics(w)
	s.writeLogMetrics(w)
}

// memberRole is an upstream's role as shown and exported: with recursion on,
// every upstream is a fallback, asked only when no name server answers.
func memberRole(m *upstream.Member, c *config.Config) string {
	if m.Fallback || c.Recursion.Enabled {
		return "fallback"
	}
	return "primary"
}

// handleHealth answers 200 when at least one upstream is healthy, 503
// otherwise, for monitors such as Uptime Kuma. Upstream addresses are not
// included, so the endpoint is safe to expose.
// health sums the server up: "ok", "unhealthy" (it cannot resolve: no
// upstream answers, and recursion is off or failing too) or "setup" (a
// fresh install, not serving DNS yet). /healthz, a cluster's Nodes page and
// the anycast check all use it.
func (s *Server) health() (status string, ok bool) {
	status, _, _, ok = s.healthDetail()
	return status, ok
}

func (s *Server) healthDetail() (status string, healthy, total int, ok bool) {
	st := s.state.Load()
	if st == nil {
		return "unhealthy", 0, 0, false
	}
	for _, u := range st.group.Members() {
		total++
		if u.Healthy() {
			healthy++
		}
	}
	recursion := st.cfg.Recursion.Enabled
	switch {
	case total == 0 && !recursion && !st.cfg.ServesDNS():
		return "setup", healthy, total, true // a fresh install: only the web interface runs
	case recursion && (s.Rec.Healthy() || healthy > 0):
	case recursion, healthy == 0:
		return "unhealthy", healthy, total, false
	}
	return "ok", healthy, total, true
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	st := s.state.Load()
	status, healthy, total, ok := s.healthDetail()
	code := http.StatusOK
	if !ok {
		code = http.StatusServiceUnavailable
	}
	recursion := st.cfg.Recursion.Enabled
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	out := map[string]any{
		"status":            status,
		"upstreams_healthy": healthy,
		"upstreams_total":   total,
		"recursion":         recursion,
		"uptime_seconds":    int(time.Since(s.Stats.Started).Seconds()),
	}
	if st.cfg.Anycast.Enabled {
		out["anycast"] = s.anycastState()
		if d := s.anycastDegraded(); len(d) > 0 {
			out["anycast_degraded"] = d
		}
	}
	json.NewEncoder(w).Encode(out)
}

// writeLogMetrics describes the query records and dnstap, when on.
func (s *Server) writeLogMetrics(w io.Writer) {
	if a := s.QArchive.State(); a.On {
		fmt.Fprintf(w, "# HELP dnsnova_query_records_written_total Queries written to the query records on disk.\n# TYPE dnsnova_query_records_written_total counter\ndnsnova_query_records_written_total %d\n", a.Written)
		fmt.Fprintf(w, "# HELP dnsnova_query_records_dropped_total Queries left out of the query records because the disk fell behind.\n# TYPE dnsnova_query_records_dropped_total counter\ndnsnova_query_records_dropped_total %d\n", a.Dropped)
		fmt.Fprintf(w, "# TYPE dnsnova_query_records_errors_total counter\ndnsnova_query_records_errors_total %d\n", a.Errors)
		fmt.Fprintf(w, "# TYPE dnsnova_query_records_bytes gauge\ndnsnova_query_records_bytes %d\n", a.Bytes)
	}
	if n := s.nod.Load(); n != nil {
		st := n.State()
		learning := 0
		if st.Learning {
			learning = 1
		}
		fmt.Fprintf(w, "# HELP dnsnova_new_domains_total Domains looked up here for the first time (newly observed).\n# TYPE dnsnova_new_domains_total counter\ndnsnova_new_domains_total %d\n", st.Total)
		fmt.Fprintf(w, "# TYPE dnsnova_new_domains_learning gauge\ndnsnova_new_domains_learning %d\n", learning)
	}
	if t := s.Tap.State(); t.On {
		up := 0
		if t.Connected {
			up = 1
		}
		fmt.Fprintf(w, "# TYPE dnsnova_dnstap_connected gauge\ndnsnova_dnstap_connected %d\n", up)
		fmt.Fprintf(w, "# TYPE dnsnova_dnstap_sent_total counter\ndnsnova_dnstap_sent_total %d\n", t.Sent)
		fmt.Fprintf(w, "# HELP dnsnova_dnstap_dropped_total Messages dropped because the collector was gone or slow.\n# TYPE dnsnova_dnstap_dropped_total counter\ndnsnova_dnstap_dropped_total %d\n", t.Dropped)
		fmt.Fprintf(w, "# TYPE dnsnova_dnstap_errors_total counter\ndnsnova_dnstap_errors_total %d\n", t.Errors)
	}
}
