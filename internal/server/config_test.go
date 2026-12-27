package server

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/harryheros/dnsnova/internal/config"
)

// set saves one changed setting as the web interface does.
func set(t *testing.T, s *Server, table, key string, v config.Value) error {
	t.Helper()
	snap := s.Snapshot()
	out, err := snap.Doc.Set(table, key, v)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.ApplyConfig(out, snap.Hash)
	return err
}

// Mistyped addresses that are refused do not push the versions that were in
// effect out of the history.
func TestRefusedChangesLeaveHistoryAlone(t *testing.T) {
	s, _, path := start(t, "")
	for i := range config.HistoryLimit + 1 {
		if err := set(t, s, "cache", "size", config.IntV(int64(50000+i))); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := s.ConfigHistory()
	file, _ := os.ReadFile(path)
	for range config.HistoryLimit {
		if err := set(t, s, "metrics", "listen", config.Str("192.0.2.77:9153")); err == nil || !strings.Contains(err.Error(), "192.0.2.77") {
			t.Fatalf("not refused: %v", err)
		}
	}
	if after, _ := s.ConfigHistory(); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("history before: %v\nafter: %v", before, after)
	}
	if now, _ := os.ReadFile(path); string(now) != string(file) {
		t.Error("the file was not put back")
	}
	if err := set(t, s, "cache", "size", config.IntV(60000)); err != nil {
		t.Errorf("saving after a refused change: %v", err)
	}
}

// When the file is gone, the running server has the only copy: saving in
// the web interface writes it again.
func TestSavingBringsADeletedFileBack(t *testing.T) {
	s, _, path := start(t, "")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := set(t, s, "cache", "size", config.IntV(50000)); err != nil {
		t.Fatal(err)
	}
	if snap, err := config.NewStore(path).Load(); err != nil || snap.Config.Cache.Size != 50000 {
		t.Fatalf("the file written: %v", err)
	}
}

// The limit is on a file, not on the primary's file with a follower's own
// settings on top.
func TestFollowerTakesAFullSizeConfiguration(t *testing.T) {
	s, _, path := start(t, "")
	shared, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	shared = append(shared, "\n#"+strings.Repeat("x", 1<<20-len(shared)-2)...)
	local := []byte("[cluster]\nrole = \"follower\"\nprimary = \"192.0.2.1:7001\"\n")
	if _, err := s.mergeSnapshot(shared, local); err != nil {
		t.Fatal(err)
	}
}
