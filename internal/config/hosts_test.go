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
	recs := ParseHostsFile(strings.NewReader(raw))
	if len(recs) != 5 {
		t.Fatalf("expected 5 records, got %d: %+v", len(recs), recs)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "hosts")
	if err := os.WriteFile(p, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded := LoadHostsFiles([]string{p, filepath.Join(dir, "missing")})
	if len(loaded) != 5 {
		t.Fatalf("expected 5 loaded records, got %d", len(loaded))
	}
}
