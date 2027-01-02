package server

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harryheros/dnsnova/internal/config"
)

// TestApplyConfigNeverWritesDiskOnFailedActivation verifies D03: a rejected
// ApplyConfig (e.g. bad listen address) never touches the on-disk file or
// history before activation succeeds.
func TestApplyConfigNeverWritesDiskOnFailedActivation(t *testing.T) {
	s, _, err := startEdited(t, func(c string) string { return c })
	if err != nil {
		t.Fatal(err)
	}
	path := s.Store.Path
	fiBefore, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	histBefore, err := s.Store.History()
	if err != nil {
		t.Fatal(err)
	}

	snap := s.Snapshot()
	orig := hostAddrs
	hostAddrs = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} }
	defer func() { hostAddrs = orig }()
	out, err := snap.Doc.Set("server", "listen", config.StrList(append(snap.Config.Server.Listen, "198.51.100.77:0")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyConfig(out, snap.Hash); err == nil {
		t.Fatal("expected ApplyConfig to fail")
	}

	fiAfter, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !fiAfter.ModTime().Equal(fiBefore.ModTime()) || fiAfter.Size() != fiBefore.Size() {
		t.Fatal("config file on disk was modified despite failed activation")
	}
	histAfter, err := s.Store.History()
	if err != nil {
		t.Fatal(err)
	}
	if len(histAfter) != len(histBefore) {
		t.Fatalf("history mutated on failed activation: before=%d after=%d", len(histBefore), len(histAfter))
	}
}

// TestDataDirChangeStaysBootBoundUntilRestart verifies D05: editing
// server.data_dir and reloading does not migrate live archive or cache paths
// away from the boot-bound directory.
func TestDataDirChangeStaysBootBoundUntilRestart(t *testing.T) {
	s, _, err := startEdited(t, func(c string) string { return c })
	if err != nil {
		t.Fatal(err)
	}
	bootDir := s.dataDir
	if bootDir == "" {
		t.Fatal("expected boot-bound dataDir to be captured at Start")
	}
	newDir := t.TempDir()
	snap := s.Snapshot()
	out, err := snap.Doc.Set("server", "data_dir", config.Str(newDir))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyConfig(out, snap.Hash); err != nil {
		t.Fatalf("ApplyConfig failed: %v", err)
	}
	if got := s.effectiveDataDir(s.Snapshot().Config); got != bootDir {
		t.Fatalf("effectiveDataDir migrated mid-run: got %q, want %q", got, bootDir)
	}
	if got := s.archiveSettings(s.Snapshot().Config).Dir; got != filepath.Join(bootDir, "querylog") {
		t.Fatalf("archive dir migrated mid-run: got %q", got)
	}
}

// TestFollowerPersistenceLagTrackedAndRetried verifies D04: when writeShared
// fails, active runtime keeps working, durableHash lags with persistErr
// reported, and recovery persists on retry without needing a new config hash.
func TestFollowerPersistenceLagTrackedAndRetried(t *testing.T) {
	s, _, err := startEdited(t, func(c string) string { return c })
	if err != nil {
		t.Fatal(err)
	}
	// Point effective dataDir to a file (so MkdirAll/writeShared fails).
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.dataDir = blocker
	shared := []byte("[cache]\nsize = 1234\n")
	hash := config.HashOf(shared)

	s.cl.mu.Lock()
	s.cl.shared = shared
	s.cl.sharedHash = hash
	s.cl.durableHash = "old-hash"
	s.cl.mu.Unlock()

	s.retryPersistShared(shared, hash)
	rep := s.nodeReport()
	if !strings.Contains(rep.ConfigError, "not persisted to disk") {
		t.Fatalf("expected persistence lag in ConfigError, got %q", rep.ConfigError)
	}

	// Storage recovers: retryPersistShared persists and clears lag.
	goodDir := t.TempDir()
	s.dataDir = goodDir
	s.retryPersistShared(shared, hash)
	rep = s.nodeReport()
	if rep.ConfigError != "" {
		t.Fatalf("expected ConfigError cleared after recovery, got %q", rep.ConfigError)
	}
	if s.cl.durableHash != hash {
		t.Fatalf("expected durableHash=%s, got %s", hash, s.cl.durableHash)
	}
	got, err := os.ReadFile(filepath.Join(goodDir, sharedFile))
	if err != nil || string(got) != string(shared) {
		t.Fatalf("persisted shared file mismatch: err=%v got=%q", err, got)
	}
}

// TestStoreMarkUnappliedAndForceHash verifies D10: failed reload marks store
// unapplied so Changed() stays true, and ChangedForceHash catches same-size
// same-mtime replacements.
func TestStoreMarkUnappliedAndForceHash(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "dnsnova.toml")
	if err := os.WriteFile(p, []byte("a = 111\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	st := config.NewStore(p)
	if _, err := st.LoadRaw(); err != nil {
		t.Fatal(err)
	}
	if st.Changed() {
		t.Fatal("expected Changed() == false right after LoadRaw")
	}

	// Same-size, same-mtime replacement:
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("a = 222\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	if !st.ChangedForceHash() {
		t.Fatal("expected ChangedForceHash() == true for same-size/same-mtime edit")
	}

	// MarkUnapplied forces Changed() == true even with no further edit.
	if _, err := st.LoadRaw(); err != nil {
		t.Fatal(err)
	}
	st.MarkUnapplied()
	if !st.Changed() {
		t.Fatal("expected Changed() == true after MarkUnapplied")
	}
}

// LoadRaw records the file before parsing. A rejected file must not become
// the watcher's new baseline, even if activation was never reached.
func TestRejectedReloadRemainsPending(t *testing.T) {
	s, _, err := startEdited(t, func(c string) string { return c })
	if err != nil {
		t.Fatal(err)
	}
	path := s.Store.Path
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	before := s.Snapshot().Hash
	if err := os.WriteFile(path, []byte("[server]\nmode = \"invalid\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if s.Reload() == nil || s.Snapshot().Hash != before {
		t.Fatal("invalid file changed the running configuration")
	}
	if !s.Store.Changed() || !s.Store.ChangedForceHash() {
		t.Fatal("rejected file was marked as applied")
	}
	if err := os.WriteFile(path, good, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if s.Store.ChangedForceHash() {
		t.Fatal("recovered file still marked pending")
	}
}
