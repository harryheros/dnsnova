package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseAndLoadHostsFiles(t *testing.T) {
	raw := strings.Join([]string{
		"# DHCP leases",
		"192.168.1.10 nas.lan nas # main NAS",
		"fd00::10 nas.lan",
		"192.168.1.20 printer.lan",
		"bad-ip ignored.lan",
		"192.168.1.30 -invalid-.lan good.lan",
	}, "\n")
	recs, err := parseHostsFile(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 5 {
		t.Fatalf("expected 5 records, got %d: %+v", len(recs), recs)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "hosts")
	if err := os.WriteFile(p, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, _ := LoadHostsFilesReport([]string{p, filepath.Join(dir, "missing")})
	if len(loaded) != 5 {
		t.Fatalf("expected 5 loaded records, got %d", len(loaded))
	}

	// Directory path is reported as a directory error, not as a >256 KiB line.
	_, probs := LoadHostsFilesReport([]string{dir})
	if len(probs) != 1 || !strings.Contains(probs[0], "is a directory") {
		t.Fatalf("unexpected directory problem: %v", probs)
	}

	// RuntimeWarnings flags a non-directory parent or non-socket target for admin.unix_socket.
	cfg := Defaults()
	cfg.Admin.UnixSocket = filepath.Join(p, "control.sock")
	warns := RuntimeWarnings(cfg)
	if len(warns) == 0 || !strings.Contains(warns[0], "not a directory") {
		t.Fatalf("expected non-directory warning, got %v", warns)
	}
}
