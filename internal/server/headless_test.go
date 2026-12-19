package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harryheros/dnsnova/internal/config"
	m "github.com/harryheros/dnsnova/internal/dnsmsg"
	"github.com/harryheros/dnsnova/internal/dnstest"
)

func TestHeadlessUnixSocketHostsAndPerClient(t *testing.T) {
	dir := t.TempDir()
	hostsPath := filepath.Join(dir, "hosts")
	sockPath := filepath.Join(dir, "dnsnova.sock")
	if err := os.WriteFile(hostsPath, []byte("192.168.1.10 nas.lan nas\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Dummy upstream so the server starts cleanly without touching the internet.
	up, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := up.ReadFrom(buf)
			if err != nil {
				return
			}
			q, _, err := m.ParseQuery(buf[:n])
			if err != nil {
				continue
			}
			var resp []byte
			if strings.EqualFold(m.NameString(q.Name), "allowed.example.") {
				resp = m.Answer(buf[:n], q, 60, []byte{93, 184, 216, 34})
			} else {
				resp = m.ErrorResponse(buf[:n], q, m.RcodeNXDomain)
			}
			up.WriteTo(resp, addr)
		}
	}()

	cfgPath := filepath.Join(dir, "dnsnova.toml")
	toml := `
[server]
mode = "private"
listen = ["127.0.0.1:0"]
data_dir = "` + dir + `"

[access]
allow = ["127.0.0.0/8"]

[upstream]
primary = ["` + up.LocalAddr().String() + `"]

[admin]
listen = ""
unix_socket = "` + sockPath + `"

[local]
hosts_files = ["` + hostsPath + `"]

[stats]
per_client = true

[filter]
enabled = true
all = true
block = ["tracker.example"]
`
	if err := os.WriteFile(cfgPath, []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := New(config.NewStore(cfgPath), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown()

	udpAddrs, _, _, _ := srv.Addrs()
	if len(udpAddrs) != 1 {
		t.Fatalf("expected 1 UDP listener, got %v", udpAddrs)
	}
	dnsAddr := udpAddrs[0]

	ask := func(name string, qtype uint16) dnstest.Resp {
		t.Helper()
		c, err := net.DialTimeout("udp", dnsAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		req := dnstest.Query(42, name, qtype, true, false)
		if _, err := c.Write(req); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		return dnstest.Parse(t, buf[:n])
	}

	// 1. Forward A & automatic reverse PTR from hosts_files.
	rA := ask("nas.lan", m.TypeA)
	if rA.Rcode != 0 || rA.AN != 1 {
		t.Fatalf("nas.lan A: rcode=%d an=%d", rA.Rcode, rA.AN)
	}
	// The line's first name answers the reverse lookup; the alias does not.
	rPTR := ask("10.1.168.192.in-addr.arpa", m.TypePTR)
	if rPTR.Rcode != 0 || rPTR.AN != 1 {
		t.Fatalf("192.168.1.10 PTR: rcode=%d an=%d (want 1: nas.lan, not the alias nas)", rPTR.Rcode, rPTR.AN)
	}
	if rA := ask("nas", m.TypeA); rA.Rcode != 0 || rA.AN != 1 {
		t.Fatalf("alias nas A: rcode=%d an=%d", rA.Rcode, rA.AN)
	}

	// 2. Filtered query + allowed query for per-client stats.
	rBlk := ask("tracker.example", m.TypeA)
	if rBlk.Rcode != m.RcodeNXDomain {
		t.Fatalf("tracker.example should be NXDOMAIN, got %d", rBlk.Rcode)
	}
	rOK := ask("allowed.example", m.TypeA)
	if rOK.Rcode != 0 || rOK.AN != 1 {
		t.Fatalf("allowed.example should succeed, got rcode=%d an=%d", rOK.Rcode, rOK.AN)
	}

	// 3. Query the local Unix control socket (with web UI disabled).
	hc := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
	}

	// GET /api/v1/status
	resp, err := hc.Get("http://dnsnova/api/v1/status")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("unix status: err=%v resp=%v", err, resp)
	}
	resp.Body.Close()

	// GET /api/v1/clients
	resp, err = hc.Get("http://dnsnova/api/v1/clients")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("unix clients: err=%v resp=%v", err, resp)
	}
	var clientsBody struct {
		On      bool `json:"on"`
		Clients []struct {
			Client  string `json:"client"`
			Queries uint64 `json:"queries"`
			Blocked uint64 `json:"blocked"`
		} `json:"clients"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&clientsBody); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !clientsBody.On || len(clientsBody.Clients) != 1 || clientsBody.Clients[0].Blocked != 1 || clientsBody.Clients[0].Queries < 4 {
		t.Fatalf("unexpected per-client stats: %+v", clientsBody)
	}

	// POST /api/v1/filter/why
	resp, err = hc.Post("http://dnsnova/api/v1/filter/why", "application/json", strings.NewReader(`{"name":"tracker.example"}`))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("unix filter/why: err=%v resp=%v", err, resp)
	}
	var why struct {
		Blocked bool `json:"blocked"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&why); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !why.Blocked {
		t.Error("expected tracker.example to report blocked=true via unix socket")
	}

	// 4. Hot-reload hosts file (new device added) and verify both A and reverse PTR.
	if err := os.WriteFile(hostsPath, []byte("192.168.1.10 nas.lan\n192.168.1.25 phone.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		rNew := ask("phone.lan", m.TypeA)
		if rNew.Rcode == 0 && rNew.AN == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("hosts_files did not hot-reload phone.lan in time: last=%+v", rNew)
		}
		time.Sleep(250 * time.Millisecond)
	}
	rNewPTR := ask("25.1.168.192.in-addr.arpa", m.TypePTR)
	if rNewPTR.Rcode != 0 || rNewPTR.AN != 1 {
		t.Fatalf("hot-reloaded PTR 25.1.168.192.in-addr.arpa: rcode=%d an=%d", rNewPTR.Rcode, rNewPTR.AN)
	}
}
