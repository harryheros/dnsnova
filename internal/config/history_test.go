package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Saves within one millisecond must each keep their own version, in order.
func TestHistoryKeepsRapidSaves(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dnsnova.toml")
	if err := os.WriteFile(path, minimal(), 0o640); err != nil {
		t.Fatal(err)
	}
	s := NewStore(path)
	snap, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	const n = HistoryLimit + 5
	for i := 1; i <= n; i++ {
		out, err := snap.Doc.Set("upstream", "parallel", IntV(int64(i%3+1)))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, []byte("# save "+string(rune('a'+i))+"\n")...)
		if snap, err = s.Write(out, snap.Hash); err != nil {
			t.Fatal(err)
		}
	}
	hist, err := s.History()
	if err != nil {
		t.Fatal(err)
	}
	if len(hist) != HistoryLimit {
		t.Fatalf("history has %d versions, want %d", len(hist), HistoryLimit)
	}
	// newest first: the newest saved version is the one before the last write
	for i, h := range hist {
		b, err := os.ReadFile(filepath.Join(s.HistoryDir, h.Name))
		if err != nil {
			t.Fatal(err)
		}
		want := "# save " + string(rune('a'+n-1-i)) + "\n"
		if len(b) < len(want) || string(b[len(b)-len(want):]) != want {
			t.Errorf("history[%d] = %s: does not end with %q", i, h.Name, want)
		}
	}
}

// saveN writes n versions, each ending in "# save <i>".
func saveN(t *testing.T, s *Store, snap *Snapshot, from, n int) *Snapshot {
	t.Helper()
	for i := from; i < from+n; i++ {
		out, err := snap.Doc.Set("upstream", "parallel", IntV(int64(i%3+1)))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, []byte(fmt.Sprintf("# save %d\n", i))...)
		if snap, err = s.Write(out, snap.Hash); err != nil {
			t.Fatal(err)
		}
	}
	return snap
}

// historyEnds checks that the versions, newest first, end with the saves
// newest .. newest-len+1 ("# save <i>"): the version before each write.
func historyEnds(t *testing.T, s *Store, newest int) {
	t.Helper()
	hist, err := s.History()
	if err != nil {
		t.Fatal(err)
	}
	if len(hist) != HistoryLimit {
		t.Fatalf("history has %d versions, want %d", len(hist), HistoryLimit)
	}
	for i, h := range hist {
		b, err := os.ReadFile(filepath.Join(s.HistoryDir, h.Name))
		if err != nil {
			t.Fatal(err)
		}
		if want := fmt.Sprintf("# save %d\n", newest-i); !strings.HasSuffix(string(b), want) {
			t.Errorf("history[%d] = %s: does not end with %q", i, h.Name, want)
		}
	}
}

// A clock that does not move (every save in one millisecond), a clock set
// back, and a restart with the clock behind the names all keep the order:
// a name freed when old versions are removed is never used again.
func TestHistoryOrderWithAnyClock(t *testing.T) {
	base := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		at   func(i int) time.Time
	}{
		{"stopped", func(int) time.Time { return base }},
		{"set back", func(i int) time.Time { return base.Add(-time.Duration(i) * time.Second) }},
		{"slow", func(i int) time.Time { return base.Add(time.Duration(i/4) * time.Millisecond) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "dnsnova.toml")
			if err := os.WriteFile(path, append(minimal(), []byte("# save 0\n")...), 0o640); err != nil {
				t.Fatal(err)
			}
			calls := 0
			clock := func() time.Time { calls++; return tc.at(calls) }
			s := NewStore(path)
			s.now = clock
			snap, err := s.Load()
			if err != nil {
				t.Fatal(err)
			}
			snap = saveN(t, s, snap, 1, HistoryLimit+7)
			historyEnds(t, s, HistoryLimit+6)

			// a restart, with the clock an hour behind the newest name
			s2 := NewStore(path)
			s2.now = func() time.Time { return base.Add(-time.Hour) }
			if snap, err = s2.Load(); err != nil {
				t.Fatal(err)
			}
			saveN(t, s2, snap, HistoryLimit+8, 3)
			historyEnds(t, s2, HistoryLimit+9)
		})
	}
}

// fileStore is a store with a configuration file name in dir.
func fileStore(t *testing.T, dir, name string) (*Store, *Snapshot) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, append(minimal(), []byte("# save 0\n")...), 0o640); err != nil {
		t.Fatal(err)
	}
	s := NewStore(path)
	snap, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	return s, snap
}

// names lists the history of s, oldest version included.
func names(t *testing.T, s *Store) string {
	t.Helper()
	list, err := s.History()
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprint(list)
}

// Configuration files in one directory share the history directory, and
// each has its own versions: listed, limited, read and deleted apart.
func TestHistoryIsPerFile(t *testing.T) {
	dir := t.TempDir()
	a, asnap := fileStore(t, dir, "home.toml")
	b, bsnap := fileStore(t, dir, "home-office.toml") // its names start like home's
	z, zsnap := fileStore(t, dir, "zone.toml")
	saveN(t, b, bsnap, 1, 2)
	saveN(t, z, zsnap, 1, HistoryLimit)
	saveN(t, a, asnap, 1, HistoryLimit+3)
	historyEnds(t, a, HistoryLimit+2)
	historyEnds(t, z, HistoryLimit-1)
	office, _ := b.History()
	if len(office) != 2 {
		t.Fatalf("home-office has %d versions, want 2", len(office))
	}
	if _, err := a.ReadHistory(office[0].Name); err == nil {
		t.Error("home reads a version of home-office")
	}
	if _, err := a.Restore(office[0].Name, ""); err == nil {
		t.Error("home restores a version of home-office")
	}
	if _, err := b.ReadHistory(office[0].Name); err != nil {
		t.Error(err)
	}
	if n, err := a.ClearHistory(); n != HistoryLimit || err != nil {
		t.Errorf("deleted %d, %v", n, err)
	}
	if left, _ := b.History(); len(left) != 2 {
		t.Errorf("deleting home's versions left %d of home-office's 2", len(left))
	}
	historyEnds(t, z, HistoryLimit-1)
}

// A change that is undone leaves the file and a full history as they were.
func TestUndoneChangeLeavesHistoryAlone(t *testing.T) {
	s, snap := fileStore(t, t.TempDir(), "dnsnova.toml")
	snap = saveN(t, s, snap, 1, HistoryLimit+2)
	before := names(t, s)
	for range 3 {
		tried, change, err := s.Try(append(minimal(), []byte("# does not work\n")...), snap.Hash)
		if err != nil {
			t.Fatal(err)
		}
		if tried.Hash == snap.Hash {
			t.Fatal("nothing was written")
		}
		if err := change.Undo(snap.Doc.Src); err != nil {
			t.Fatal(err)
		}
	}
	if after := names(t, s); after != before {
		t.Errorf("history before: %s\nafter: %s", before, after)
	}
	if s.Changed() {
		t.Error("the file put back counts as changed by someone else")
	}
	saveN(t, s, snap, HistoryLimit+3, 1)
	historyEnds(t, s, HistoryLimit+2)

	// not over an edit made in between
	snap, _ = s.Load()
	_, change, err := s.Try(minimal(), snap.Hash)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.Path, append(minimal(), []byte("# by hand\n")...), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := change.Undo(snap.Doc.Src); err != ErrConflict {
		t.Errorf("undo over someone else's edit: %v", err)
	}
}

// A file that cannot be written leaves a full history as it was.
func TestFailedWriteLeavesHistoryAlone(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes to a read-only directory")
	}
	dir := t.TempDir()
	s, snap := fileStore(t, dir, "dnsnova.toml")
	snap = saveN(t, s, snap, 1, HistoryLimit)
	before := names(t, s)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o755)
	if _, err := s.Write(minimal(), snap.Hash); err == nil {
		t.Fatal("written to a read-only directory")
	}
	if after := names(t, s); after != before {
		t.Errorf("history before: %s\nafter: %s", before, after)
	}
}

// What is written can be read again at the next start.
func TestWriteRefusesWhatIsNotRead(t *testing.T) {
	s, snap := fileStore(t, t.TempDir(), "dnsnova.toml")
	src := append(minimal(), '#')
	src = append(src, []byte(strings.Repeat("x", maxFileSize-len(src)))...)
	snap, err := s.Write(src, snap.Hash)
	if err != nil {
		t.Fatalf("exactly 1 MiB: %v", err)
	}
	if _, err := s.Write(append(src, 'x'), snap.Hash); err == nil {
		t.Error("wrote more than is read")
	}
	if now, err := s.Load(); err != nil || now.Hash != snap.Hash {
		t.Errorf("reading it again: %v", err)
	}
}

// A history name the file system refuses is an error, not a reason to try
// the next one forever.
func TestHistoryNameRefusedByTheFileSystem(t *testing.T) {
	s, snap := fileStore(t, t.TempDir(), strings.Repeat("a", 236)+".toml")
	done := make(chan error, 1)
	go func() { _, err := s.Write(minimal(), snap.Hash); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Skip("this file system takes long names")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still looking for a name")
	}
}
