package server

import (
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harryheros/dnsnova/internal/config"
	m "github.com/harryheros/dnsnova/internal/dnsmsg"
	"github.com/harryheros/dnsnova/internal/dnstest"
)

func quietServer() *Server {
	return &Server{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// The control socket replaces a stale socket, never another kind of file.
func TestControlSocketReplacesOnlySockets(t *testing.T) {
	p := filepath.Join(t.TempDir(), "control.sock")
	if err := os.WriteFile(p, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if l, err := quietServer().listenAdminUnix(p); err == nil {
		l.close()
		t.Fatal("a regular file was replaced by the control socket")
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != "keep me" {
		t.Fatalf("the regular file was changed: %q, %v", b, err)
	}
}

// Closing an old listener never removes a newer socket at the same path,
// as when a reload moves the socket away and straight back.
func TestControlSocketCloseKeepsNewer(t *testing.T) {
	p := filepath.Join(t.TempDir(), "control.sock")
	s := quietServer()
	old, err := s.listenAdminUnix(p)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Lstat(p)
	if fi.Mode().Perm() != 0o660 || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket mode %v", fi.Mode())
	}
	cur, err := s.listenAdminUnix(p)
	if err != nil {
		t.Fatal(err)
	}
	old.close()
	if _, err := os.Lstat(p); err != nil {
		t.Fatal("closing the old listener removed the new socket")
	}
	if c, err := net.Dial("unix", p); err != nil {
		t.Fatalf("the new socket does not answer: %v", err)
	} else {
		c.Close()
	}
	cur.close()
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatal("the socket was left behind")
	}
}

// A control socket that cannot be created must not keep DNS from starting:
// with Restart=always that would be an outage.
func TestStartsWithoutControlSocket(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "file")
	os.WriteFile(blocker, nil, 0o600)
	up, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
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
unix_socket = "` + filepath.Join(blocker, "control.sock") + `"
[local]
records = ["nas.lan 192.168.1.10"]
`
	os.WriteFile(cfgPath, []byte(toml), 0o600)
	srv, err := New(config.NewStore(cfgPath), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("DNS did not start because of the control socket: %v", err)
	}
	defer srv.Shutdown()
	udp, _, _, _ := srv.Addrs()
	c, err := net.DialTimeout("udp", udp[0], 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write(dnstest.Query(7, "nas.lan", m.TypeA, true, false))
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if r := dnstest.Parse(t, buf[:n]); r.Rcode != 0 || r.AN != 1 {
		t.Fatalf("nas.lan: %+v", r)
	}
}

// Hosts files that cannot be used say so instead of answering nothing.
func TestHostsFilesReportProblems(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "hosts")
	long := filepath.Join(dir, "long")
	os.WriteFile(good, []byte("192.168.1.5 a.lan b\n"), 0o644)
	os.WriteFile(long, []byte("192.168.1.6 c.lan\n"+strings.Repeat("x", 300<<10)+"\n192.168.1.7 d.lan\n"), 0o644)
	recs, problems := config.LoadHostsFilesReport([]string{good, filepath.Join(dir, "missing"), long})
	if len(recs) != 3 || recs[1].Name != "b" || !recs[1].Alias || recs[0].Alias {
		t.Fatalf("records = %+v", recs)
	}
	joined := strings.Join(problems, "\n")
	for _, want := range []string{"missing does not exist", "longer than 256 KiB"} {
		if !strings.Contains(joined, want) {
			t.Errorf("problems lack %q:\n%s", want, joined)
		}
	}
}
