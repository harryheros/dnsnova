package insight

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// TestArchiveRetentionFailureSurfacedWhenDisabled verifies D02: when disabling
// the archive fails to delete existing files (e.g. read-only storage), State
// surfaces the cleanup error and retains FullIPOnDisk / FullIPCheck evidence.
func TestArchiveRetentionFailureSurfacedWhenDisabled(t *testing.T) {
	dir := t.TempDir()
	a := NewArchive()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	a.now = func() time.Time { return now }
	a.Configure(ArchiveSettings{Dir: dir, Days: 7, FullIP: true})
	a.Add(Query{Time: now, Name: "example.com.", Type: "A", Rcode: "NOERROR", Source: "cache"}, netip.MustParseAddr("192.0.2.10"))
	a.drain()

	origRemove := removeFile
	removeFile = func(string) error { return errors.New("read-only file system") }
	defer func() { removeFile = origRemove }()

	a.Configure(ArchiveSettings{Dir: dir, Days: 0, FullIP: false})
	st := a.State()
	if st.On {
		t.Fatal("expected archive off")
	}
	if st.Files == 0 {
		t.Fatal("expected residual file on disk after failed delete")
	}
	if st.LastErr == "" {
		t.Fatal("expected LastErr to surface cleanup failure")
	}
	if st.FullIPCheck != "failed" {
		t.Fatalf("expected FullIPCheck=failed when files remain after failed disable sweep, got %q", st.FullIPCheck)
	}

	// Once storage recovers and sweep succeeds, error clears and files are gone.
	removeFile = origRemove
	a.Sweep()
	st = a.State()
	if st.Files != 0 || st.LastErr != "" {
		t.Fatalf("expected clean state after recovery sweep, got files=%d err=%q", st.Files, st.LastErr)
	}
}

// TestArchiveEpochRetirementSeparatedFromOverload verifies D01: deliberate
// retirement of old-epoch items does not inflate the overload dropped counter.
func TestArchiveEpochRetirementSeparatedFromOverload(t *testing.T) {
	a := NewArchive()
	dir := t.TempDir()
	now := time.Now().UTC()
	a.Configure(ArchiveSettings{Dir: dir, Days: 2, FullIP: true})
	a.Add(Query{Time: now, Name: "stale.example.", Type: "A", Rcode: "NOERROR", Source: "cache"}, netip.MustParseAddr("192.0.2.1"))
	a.Configure(ArchiveSettings{Dir: dir, Days: 0})
	a.drain()
	if a.retired.Load() != 1 {
		t.Fatalf("expected 1 retired record, got %d", a.retired.Load())
	}
	if a.State().Dropped != 0 {
		t.Fatalf("expected 0 overload drops, got %d", a.State().Dropped)
	}
}

// TestArchiveSearchRespectsCanceledContextAndRunsConcurrently verifies D12:
// Search honors canceled contexts immediately and allows concurrent readers.
func TestArchiveSearchRespectsCanceledContextAndRunsConcurrently(t *testing.T) {
	dir := t.TempDir()
	a := NewArchive()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	a.now = func() time.Time { return now }
	a.Configure(ArchiveSettings{Dir: dir, Days: 7})
	for i := 0; i < 20; i++ {
		a.Add(Query{Time: now.Add(time.Duration(i) * time.Second), Name: "ok.example.", Type: "A", Rcode: "NOERROR", Source: "cache"}, netip.MustParseAddr("192.0.2.5"))
	}
	a.drain()

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.Search(canceled, ArchiveQuery{Limit: 10}); !errors.Is(err, ErrSearchTimeout) {
		t.Fatalf("expected ErrSearchTimeout on canceled context, got %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := a.Search(context.Background(), ArchiveQuery{Name: "ok.example", Limit: 10})
			if err != nil {
				errs <- err
				return
			}
			if len(res) != 10 {
				errs <- errors.New("unexpected result count")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	// Verify directory check with unreadable target still fails cleanly.
	bad := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(bad, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.Configure(ArchiveSettings{Dir: bad, Days: 1})
	if _, err := a.Search(context.Background(), ArchiveQuery{Limit: 1}); err == nil {
		t.Fatal("expected error when archive dir is unreadable")
	}
}
