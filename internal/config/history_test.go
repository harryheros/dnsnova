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
