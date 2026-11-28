package insight

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func marker(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, fullMarker))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func onDisk(t *testing.T, a *Archive, full, onDisk bool, until string) {
	t.Helper()
	st := a.State()
	if st.FullIP != full || st.FullIPOnDisk != onDisk || st.FullIPUntil != until {
		t.Fatalf("full_ip %v, on disk %v, until %q; want %v, %v, %q", st.FullIP, st.FullIPOnDisk, st.FullIPUntil, full, onDisk, until)
	}
}

// Turning whole addresses off does not rewrite the files written before:
// they are reported as on disk, with the day they are deleted, until then.
func TestArchiveWholeAddressesAfterTurningThemOff(t *testing.T) {
	a, dir, now, _ := testArchive(t, 3, true)
	day1 := now.get()
	a.Add(q(day1, "one.example", "NOERROR", "cache"), alice)
	a.drain()
	onDisk(t, a, true, true, "")
	if m := marker(t, dir); m != "2026-11-14" {
		t.Fatalf("marker %q", m)
	}

	a.Configure(ArchiveSettings{Dir: dir, Days: 3, FullIP: false})
	a.Add(q(day1.Add(time.Minute), "two.example", "NOERROR", "cache"), alice)
	a.drain()
	onDisk(t, a, false, true, "2026-11-17")

	now.set(day1.Add(24 * time.Hour))
	a.Add(q(now.get(), "three.example", "NOERROR", "cache"), alice)
	a.drain()
	onDisk(t, a, false, true, "2026-11-17")

	// three days kept: on 2026-11-17 the day with whole addresses goes
	now.set(day1.Add(72 * time.Hour))
	a.Sweep()
	onDisk(t, a, false, false, "")
	if m := marker(t, dir); m != "" {
		t.Fatalf("marker %q after the last such file was deleted", m)
	}
	for _, x := range search(t, a, ArchiveQuery{}) {
		if !strings.HasSuffix(x.Client, ".x") {
			t.Fatalf("a whole address is still on disk: %+v", x)
		}
	}
}

// An archive from before the marker is read once: the last day with whole
// addresses is found (newest first), and a restart reads the marker.
func TestArchiveFindsWholeAddressesWrittenBefore(t *testing.T) {
	line := func(day, client string) []byte {
		x := q(time.Date(2026, 11, 0, 9, 0, 0, 0, time.UTC), "a.example", "NOERROR", "cache")
		x.Time, _ = time.Parse(time.DateOnly, day)
		x.Client = client
		return []byte(formatLine(x))
	}
	gz := func(b []byte) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		zw.Write(b)
		zw.Close()
		return buf.Bytes()
	}
	at := func() time.Time { return time.Date(2026, 11, 14, 10, 0, 0, 0, time.UTC) }
	for _, tc := range []struct {
		name  string
		files map[string][]byte
		until string
	}{
		{"whole addresses earlier", map[string][]byte{
			"2026-11-11.tsv.gz": gz(line("2026-11-11", "192.168.1.23")),
			"2026-11-12.tsv.gz": gz(append(line("2026-11-12", "192.168.1.x"), line("2026-11-12", "2001:db8::1")...)),
			"2026-11-13.tsv.gz": gz(line("2026-11-13", "2001:db8:1::/48")),
			"2026-11-14.tsv":    line("2026-11-14", "192.168.1.x"),
		}, "2026-11-19"},
		{"shortened only", map[string][]byte{
			"2026-11-12.tsv.gz": gz(line("2026-11-12", "192.168.1.x")),
			"2026-11-14.tsv":    line("2026-11-14", "2001:db8:1::/48"),
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), ArchiveDir)
			os.MkdirAll(dir, 0o700)
			for n, b := range tc.files {
				os.WriteFile(filepath.Join(dir, n), b, 0o600)
			}
			a := NewArchive()
			a.now = at
			a.Configure(ArchiveSettings{Dir: dir, Days: 7})
			a.startScan() // as Run does
			a.scans.Wait()
			onDisk(t, a, false, tc.until != "", tc.until)

			b := NewArchive() // a restart: the marker, no scan
			b.now = at
			b.Configure(ArchiveSettings{Dir: dir, Days: 7})
			if b.scanWant != "" || b.scanning != "" {
				t.Fatal("scanned again despite the marker")
			}
			onDisk(t, b, false, tc.until != "", tc.until)
		})
	}
}

// Until the files from before the marker are read, nothing is claimed
// about them; a file that cannot be read (a damaged gzip) keeps it so,
// never taken as "none"; a damaged marker is read again; empty files and
// an empty marker mean none.
func TestArchiveWholeAddressStatesWhileUnknown(t *testing.T) {
	at := func() time.Time { return time.Date(2026, 11, 14, 10, 0, 0, 0, time.UTC) }
	full := []byte(formatLine(Query{Time: time.Date(2026, 11, 12, 9, 0, 0, 0, time.UTC), Client: "192.168.1.23", Proto: "udp", Name: "a.example", Type: "A", Rcode: "NOERROR", Source: "cache"}))
	var gzFull bytes.Buffer
	zw := gzip.NewWriter(&gzFull)
	zw.Write(bytes.Repeat(full, 50))
	zw.Close()
	open := func(t *testing.T, files map[string][]byte) (*Archive, string) {
		dir := filepath.Join(t.TempDir(), ArchiveDir)
		os.MkdirAll(dir, 0o700)
		for n, b := range files {
			os.WriteFile(filepath.Join(dir, n), b, 0o600)
		}
		a := NewArchive()
		a.now = at
		a.Configure(ArchiveSettings{Dir: dir, Days: 7})
		return a, dir
	}
	scan := func(a *Archive) { a.startScan(); a.scans.Wait() }

	t.Run("checking", func(t *testing.T) {
		a, _ := open(t, map[string][]byte{"2026-11-12.tsv.gz": gzFull.Bytes()})
		if st := a.State(); st.FullIPCheck != "checking" || st.FullIPOnDisk {
			t.Fatalf("before the scan: %+v", st)
		}
		scan(a)
		if st := a.State(); st.FullIPCheck != "" || !st.FullIPOnDisk || st.FullIPUntil != "2026-11-19" {
			t.Fatalf("after the scan: %+v", st)
		}
	})
	for name, b := range map[string][]byte{
		"not gzip":  []byte("not gzip at all"),
		"truncated": gzFull.Bytes()[:gzFull.Len()/2],
	} {
		t.Run(name, func(t *testing.T) {
			a, dir := open(t, map[string][]byte{"2026-11-12.tsv.gz": b, "2026-11-13.tsv": []byte(formatLine(Query{Time: at(), Client: "192.168.1.x", Name: "b.example"}))})
			scan(a)
			if st := a.State(); st.FullIPCheck != "failed" || st.FullIPOnDisk {
				t.Fatalf("a file that cannot be read: %+v", st)
			}
			if _, err := os.Stat(filepath.Join(dir, fullMarker)); err == nil {
				t.Fatal("a marker written although a file could not be read")
			}
		})
	}
	t.Run("damaged marker", func(t *testing.T) {
		a, dir := open(t, map[string][]byte{"2026-11-12.tsv.gz": gzFull.Bytes(), fullMarker: []byte("2026-1")})
		if st := a.State(); st.FullIPCheck != "checking" {
			t.Fatalf("a damaged marker taken as known: %+v", st)
		}
		scan(a)
		if m := marker(t, dir); m != "2026-11-12" {
			t.Fatalf("marker %q", m)
		}
	})
	t.Run("empty file and empty marker", func(t *testing.T) {
		a, _ := open(t, map[string][]byte{"2026-11-12.tsv": nil})
		scan(a)
		if st := a.State(); st.FullIPCheck != "" || st.FullIPOnDisk {
			t.Fatalf("an empty file: %+v", st)
		}
		b, _ := open(t, map[string][]byte{"2026-11-12.tsv.gz": gzFull.Bytes(), fullMarker: []byte("\n")})
		if st := b.State(); st.FullIPCheck != "" || st.FullIPOnDisk {
			t.Fatalf("an empty marker says none: %+v", st)
		}
	})
}
