package server

import (
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/harryheros/dnsnova/internal/config"
	m "github.com/harryheros/dnsnova/internal/dnsmsg"
	"github.com/harryheros/dnsnova/internal/dnstest"
	"github.com/harryheros/dnsnova/internal/resolver"
	"github.com/harryheros/dnsnova/internal/stats"
)

func TestGuestLocalVisibility(t *testing.T) {
	var c config.Config
	c.Clients.Groups = []string{
		"trusted link=br0",
		"guest link=br1 10.8.0.0/24 nolocal",
		"unknown fe80::/10 nolocal",
	}
	c.Local.Domains = []string{"home"}
	c.Local.BlockSingleLabel = true
	// Give 192.168.1.5 a single canonical name so its reverse PTR returns 1 answer.
	recs, err := config.ParseLocalRecords([]string{
		"nas.home 192.168.1.5",
		"nas.home fd00::5",
		"nas 192.168.1.6",
	})
	if err != nil {
		t.Fatal(err)
	}
	r := resolver.New(resolver.Settings{
		Groups:           groupsFrom(&c),
		Local:            resolver.NewLocalNames(recs),
		LocalDomains:     resolver.LocalDomainsSet(c.Local.Domains),
		BlockSingleLabel: c.Local.BlockSingleLabel,
	}, nil, stats.New())
	for _, tc := range []struct {
		name string
		typ  uint16
		want int // expected answer count for trusted
	}{
		{"nas.home", 1, 1},
		{"nas.home", 28, 1},
		{"nas", 1, 1},
		{"5.1.168.192.in-addr.arpa", 12, 1},
		{"missing.home", 1, 0},
		{"printer", 1, 0},
	} {
		for _, udp := range []bool{true, false} {
			for _, src := range []string{"fe80::2%br1", "fe80::2%br0", "10.8.0.4", "fe80::2%br9", "fe80::2%br0", "fe80::2%br1"} {
				res, ok := r.ResolveCached(dnstest.Query(1, tc.name, tc.typ, false, false), resolver.Opts{Client: netip.MustParseAddr(src), UDP: udp})
				if !ok {
					t.Fatalf("local question escaped to upstream: %s", tc.name)
				}
				got := dnstest.Parse(t, res.Resp)
				if src == "fe80::2%br0" && tc.want > 0 {
					if got.AN != tc.want {
						t.Fatalf("trusted %s got %d answers, want %d", tc.name, got.AN, tc.want)
					}
				} else if got.AN != 0 || got.Rcode != m.RcodeNXDomain {
					t.Fatalf("%s can see %s type %d (an=%d rcode=%d)", src, tc.name, tc.typ, got.AN, got.Rcode)
				}
			}
		}
	}
}

func TestScopedGroupConfig(t *testing.T) {
	for _, line := range []string{"guest link=br1 nolocal", "trusted link=br0 10.1.0.0/16"} {
		if _, err := config.ParseGroups([]string{line}); err != nil {
			t.Fatal(err)
		}
	}
	for _, lines := range [][]string{
		{"g link="},
		{"g link=br1", "h link=br1"},
		{"g link=bad/name"},
		{"g nolocal"},
		{"g link=br1 nolocal nolocal"},
	} {
		if _, err := config.ParseGroups(lines); err == nil {
			t.Fatal(lines)
		}
	}
}

func TestLocalDomainsConfig(t *testing.T) {
	got, err := config.ParseLocalDomains([]string{"lan", "Home.Arpa."})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "lan" || got[1] != "home.arpa" {
		t.Fatalf("got %v", got)
	}
	for _, bad := range [][]string{
		{""},
		{"bad..name"},
		{"-bad"},
		{"lan", "LAN."},
		{"bad name"},
	} {
		if _, err := config.ParseLocalDomains(bad); err == nil {
			t.Fatalf("expected error for %v", bad)
		}
	}
}

func TestZoneStaleDetection(t *testing.T) {
	orig := ifaceIndexByName
	defer func() { ifaceIndexByName = orig }()

	idx := 7
	ifaceIndexByName = func(name string) int {
		if name == "vl-iot" {
			return idx
		}
		return 0
	}

	if z, i := listenZone("192.168.1.1:53"); z != "" || i != 0 {
		t.Fatalf("IPv4 listenZone = (%q, %d)", z, i)
	}
	if z, i := listenZone("[2001:db8::1]:53"); z != "" || i != 0 {
		t.Fatalf("global IPv6 listenZone = (%q, %d)", z, i)
	}
	z, bound := listenZone("[fe80::1%vl-iot]:53")
	if z != "vl-iot" || bound != 7 {
		t.Fatalf("scoped listenZone = (%q, %d), want (vl-iot, 7)", z, bound)
	}
	if bindAddr, rz, ri := resolveListenAddr("[fe80::1%vl-iot]:53"); bindAddr != "[fe80::1%7]:53" || rz != "vl-iot" || ri != 7 {
		t.Fatalf("resolveListenAddr = (%q, %q, %d), want ([fe80::1%%7]:53, vl-iot, 7)", bindAddr, rz, ri)
	}
	if got := withPort("[fe80::1%12]:0", 5353); got != "[fe80::1%12]:5353" {
		t.Fatalf("withPort = %q, want [fe80::1%%12]:5353", got)
	}
	if zoneStale(z, bound) {
		t.Fatal("unchanged interface index reported stale")
	}
	// Interface disappeared temporarily: not yet recreated, do not thrash.
	idx = 0
	if zoneStale(z, bound) {
		t.Fatal("missing interface reported stale")
	}
	// Interface recreated with a new index: must rebind.
	idx = 12
	if !zoneStale(z, bound) {
		t.Fatal("recreated interface index not detected as stale")
	}
	if zoneStale("", 0) {
		t.Fatal("non-scoped listener reported stale")
	}
}

func TestSyncListenersRebindsStaleScoped(t *testing.T) {
	origLookup := ifaceIndexByName
	defer func() { ifaceIndexByName = origLookup }()

	idx := 7
	ifaceIndexByName = func(name string) int {
		if name == "vl-iot" {
			return idx
		}
		return 0
	}

	s, _, _ := start(t, "")

	s.mu.Lock()
	origUDP := s.udp["127.0.0.1:0"]
	origTCP := s.tcp["127.0.0.1:0"]
	origUDP.zone, origUDP.ifIndex = "vl-iot", 7
	origTCP.zone, origTCP.ifIndex = "vl-iot", 7
	s.mu.Unlock()

	// Unchanged interface index: reload must leave listeners untouched.
	if err := s.Reload(); err != nil {
		t.Fatalf("reload (unchanged): %v", err)
	}
	s.mu.Lock()
	if s.udp["127.0.0.1:0"] != origUDP || s.tcp["127.0.0.1:0"] != origTCP {
		s.mu.Unlock()
		t.Fatal("listeners were rebound when interface index had not changed")
	}
	s.mu.Unlock()

	// Interface recreated with new index: reload must rebind both UDP and TCP.
	idx = 12
	if err := s.Reload(); err != nil {
		t.Fatalf("reload (recreated): %v", err)
	}
	s.mu.Lock()
	newUDP := s.udp["127.0.0.1:0"]
	newTCP := s.tcp["127.0.0.1:0"]
	s.mu.Unlock()
	if newUDP == origUDP || newTCP == origTCP {
		t.Fatal("stale scoped listeners were not rebound on reload")
	}

	udp, _, _, _ := s.Addrs()
	resp, err := udpAsk(t, udp[0], dnstest.Query(9, "rebound.test", 1, true, false), time.Second)
	if err != nil {
		t.Fatalf("query after rebind failed: %v", err)
	}
	if got := dnstest.Parse(t, resp); got.Rcode != m.RcodeNoError || got.AN == 0 {
		t.Fatalf("unexpected answer after rebind: rcode=%d an=%d", got.Rcode, got.AN)
	}
}

// DN25-02 & DN25-04: a failed reload after closing stale scoped listeners must
// restore them, and plain HTTP DoH & metrics listeners must also rebind when
// their scoped interface index changes.
func TestScopedHTTPRebindAndRollbackPreservesListeners(t *testing.T) {
	origLookup := ifaceIndexByName
	defer func() { ifaceIndexByName = origLookup }()

	idx := 7
	ifaceIndexByName = func(name string) int {
		if name == "vl-iot" {
			return idx
		}
		return 0
	}

	s, auth, path := start(t, "")

	// DN25-04: mark plain HTTP DoH and metrics listeners as scoped and verify
	// Reload rebinds both when the interface index changes.
	s.mu.Lock()
	origDoH := s.doh
	origMetrics := s.metrics
	origDoH.zone, origDoH.ifIndex = "vl-iot", 7
	origMetrics.zone, origMetrics.ifIndex = "vl-iot", 7
	s.mu.Unlock()

	idx = 12
	if err := s.Reload(); err != nil {
		t.Fatalf("reload (HTTP/metrics rebind): %v", err)
	}
	s.mu.Lock()
	if s.doh == origDoH || s.doh == nil {
		s.mu.Unlock()
		t.Fatal("stale scoped DoH listener was not rebound on reload")
	}
	if s.metrics == origMetrics || s.metrics == nil {
		s.mu.Unlock()
		t.Fatal("stale scoped metrics listener was not rebound on reload")
	}
	// DN25-02: now mark UDP & TCP stale, occupy a port, and change DoH listen
	// to that occupied port so Reload fails AFTER UDP & TCP were replaced.
	s.udp["127.0.0.1:0"].zone, s.udp["127.0.0.1:0"].ifIndex = "vl-iot", 12
	s.tcp["127.0.0.1:0"].zone, s.tcp["127.0.0.1:0"].ifIndex = "vl-iot", 12
	s.mu.Unlock()

	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()

	idx = 19
	writeConfig(t, path, auth.Addr, "")
	// Replace doh.listen with the occupied address to force Reload failure.
	badCfg := `[server]
mode = "public"
listen = ["127.0.0.1:0"]
data_dir = "` + path[:len(path)-len("/dnsnova.toml")] + `"

[doh]
listen = "` + busy.Addr().String() + `"

[metrics]
listen = "127.0.0.1:0"

[upstream]
primary = ["udp://` + auth.Addr + `"]
bootstrap = []
timeout = "2s"

[limits]
client_qps = 0
prefix_qps = 0
global_qps = 0
rrl_rate = 0
`
	if err := os.WriteFile(path, []byte(badCfg), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(); err == nil {
		t.Fatal("expected reload with occupied doh.listen to fail")
	}
	s.mu.Lock()
	udpCount, tcpCount := len(s.udp), len(s.tcp)
	s.mu.Unlock()
	if udpCount != 1 || tcpCount != 1 {
		t.Fatalf("after rejected reload: udp=%d tcp=%d, want 1 and 1", udpCount, tcpCount)
	}
	udp, _, _, _ := s.Addrs()
	resp, err := udpAsk(t, udp[0], dnstest.Query(11, "rollback.test", 1, true, false), time.Second)
	if err != nil {
		t.Fatalf("DNS stopped answering after rejected reload: %v", err)
	}
	if got := dnstest.Parse(t, resp); got.Rcode != m.RcodeNoError || got.AN == 0 {
		t.Fatalf("unexpected answer after rejected reload: rcode=%d an=%d", got.Rcode, got.AN)
	}
}

// DN25-07: replacing an HTTPS/HTTP3 listener (toggling http3 or changing path)
// followed by a later reload failure must release the replacement TCP socket
// synchronously so the previous HTTPS endpoint is always restored and answers
// live DoH queries, even under GOMAXPROCS(1).
func TestHTTPSRollbackPreservesEndpoint(t *testing.T) {
	for _, procs := range []int{1, runtime.GOMAXPROCS(0)} {
		t.Run(fmt.Sprintf("procs=%d", procs), func(t *testing.T) {
			prev := runtime.GOMAXPROCS(procs)
			defer runtime.GOMAXPROCS(prev)

			auth := dnstest.Serve(t)
			dir := t.TempDir()
			writeCert(t, dir, "dns.test")

			// Reserve a loopback port free on both TCP and UDP (for HTTPS + HTTP/3)
			// so rollback must rebind the exact same address.
			var httpsAddr string
			for range 20 {
				probe, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				addr := probe.Addr().String()
				udpProbe, uerr := net.ListenPacket("udp", addr)
				probe.Close()
				if uerr == nil {
					udpProbe.Close()
					httpsAddr = addr
					break
				}
			}
			if httpsAddr == "" {
				t.Fatal("could not find a free TCP+UDP port")
			}

			// Occupy a second port to force Reload to fail after replacing HTTPS.
			busy, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer busy.Close()

			path := filepath.Join(dir, "dnsnova.toml")
			mkCfg := func(h3 bool, dohPath, plainDoH string) string {
				return fmt.Sprintf(`[server]
mode = "public"
listen = ["127.0.0.1:0"]
data_dir = %q

[tls]
certificate = "files"
cert_file = %q
key_file = %q

[doh]
listen = %q
https_listen = [%q]
path = %q
http3 = %t

[upstream]
primary = ["udp://%s"]
bootstrap = []
timeout = "2s"

[limits]
client_qps = 0
prefix_qps = 0
global_qps = 0
rrl_rate = 0
`, dir, filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), plainDoH, httpsAddr, dohPath, h3, auth.Addr)
			}
			if err := os.WriteFile(path, []byte(mkCfg(true, "/dns-query", "")), 0o640); err != nil {
				t.Fatal(err)
			}
			s, err := New(config.NewStore(path), slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Start(); err != nil {
				t.Fatal(err)
			}
			defer s.Shutdown()

			cli := &http.Client{
				Timeout: 2 * time.Second,
				Transport: &http.Transport{
					TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
					DisableKeepAlives: true,
				},
			}
			q := dnstest.Query(13, "https-rollback.test", m.TypeA, true, false)
			url := "https://" + httpsAddr + "/dns-query?dns=" + base64.RawURLEncoding.EncodeToString(q)
			checkDoH := func(step string) {
				t.Helper()
				resp, err := cli.Get(url)
				if err != nil {
					t.Fatalf("%s: DoH GET failed: %v", step, err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("%s: DoH status=%d", step, resp.StatusCode)
				}
				if got := dnstest.Parse(t, body); got.Rcode != m.RcodeNoError || got.AN == 0 {
					t.Fatalf("%s: bad DNS answer rcode=%d an=%d", step, got.Rcode, got.AN)
				}
			}

			checkDoH("initial")

			// Repeat 30 rejected reloads alternating HTTP/3 toggle and path change.
			for i := range 30 {
				h3 := i%2 == 1
				p := "/dns-query"
				if h3 {
					p = "/alt-query"
				}
				if err := os.WriteFile(path, []byte(mkCfg(h3, p, busy.Addr().String())), 0o640); err != nil {
					t.Fatal(err)
				}
				if err := s.Reload(); err == nil {
					t.Fatalf("iter %d: expected reload to fail on occupied doh.listen", i)
				}
				s.mu.Lock()
				nHTTPS := len(s.https)
				s.mu.Unlock()
				if nHTTPS != 1 {
					t.Fatalf("iter %d: https listeners=%d, want 1", i, nHTTPS)
				}
				checkDoH(fmt.Sprintf("iter %d", i))
			}
		})
	}
}

// DN25-11: switching admin.listen between wildcard and specific address on the
// same port followed by a later metrics listener failure must restore the
// original admin listener (and remain reachable after a subsequent reload),
// leave DNS working, and restore the configuration file.
func TestAdminWildcardReplacementRollback(t *testing.T) {
	for _, tc := range []struct {
		name      string
		initialFn func(port int) string
		targetFn  func(port int) string
	}{
		{"wildcard-to-specific", func(p int) string { return fmt.Sprintf(":%d", p) }, func(p int) string { return fmt.Sprintf("127.0.0.1:%d", p) }},
		{"specific-to-wildcard", func(p int) string { return fmt.Sprintf("127.0.0.1:%d", p) }, func(p int) string { return fmt.Sprintf(":%d", p) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth := dnstest.Serve(t)
			dir := t.TempDir()

			probe, err := net.Listen("tcp", ":0")
			if err != nil {
				t.Fatal(err)
			}
			port := probe.Addr().(*net.TCPAddr).Port
			probe.Close()

			busy, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer busy.Close()

			initAddr := tc.initialFn(port)
			targetAddr := tc.targetFn(port)
			path := filepath.Join(dir, "dnsnova.toml")
			writeConfig(t, path, auth.Addr, fmt.Sprintf("\n[admin]\nlisten = %q\n", initAddr))
			origFile, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			s, err := New(config.NewStore(path), slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Start(); err != nil {
				t.Fatal(err)
			}
			defer s.Shutdown()

			checkAdmin := func(step string) {
				t.Helper()
				cli := &http.Client{Timeout: 2 * time.Second}
				resp, err := cli.Get(fmt.Sprintf("http://127.0.0.1:%d/api/v1/setup", port))
				if err != nil {
					t.Fatalf("%s: admin GET failed: %v", step, err)
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("%s: admin status=%d, want 200", step, resp.StatusCode)
				}
			}

			checkAdmin("initial")

			snap := s.Snapshot()
			out, err := snap.Doc.Set("admin", "listen", config.Str(targetAddr))
			if err != nil {
				t.Fatal(err)
			}
			// Re-parse so we can also set an occupied metrics.listen in the same transaction.
			doc2, err := config.Parse(out)
			if err != nil {
				t.Fatal(err)
			}
			out, err = doc2.Set("metrics", "listen", config.Str(busy.Addr().String()))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.ApplyConfig(out, snap.Hash); err == nil {
				t.Fatal("expected ApplyConfig with occupied metrics.listen to fail")
			}

			// Original configuration file must be restored byte-for-byte.
			gotFile, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(gotFile) != string(origFile) {
				t.Fatal("config file was not restored after rejected ApplyConfig")
			}

			// Original admin endpoint must still be reachable after rollback.
			checkAdmin("after-rollback")

			// A subsequent ordinary reload must keep the admin endpoint reachable.
			if err := s.Reload(); err != nil {
				t.Fatalf("subsequent reload failed: %v", err)
			}
			checkAdmin("after-subsequent-reload")

			// DNS must remain operational throughout.
			udp, _, _, _ := s.Addrs()
			resp, err := udpAsk(t, udp[0], dnstest.Query(17, "admin-rollback.test", m.TypeA, true, false), time.Second)
			if err != nil {
				t.Fatalf("DNS query after rollback failed: %v", err)
			}
			if got := dnstest.Parse(t, resp); got.Rcode != m.RcodeNoError || got.AN == 0 {
				t.Fatalf("unexpected DNS answer: rcode=%d an=%d", got.Rcode, got.AN)
			}
		})
	}
}
