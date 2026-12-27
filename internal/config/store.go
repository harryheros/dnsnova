package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// HistoryLimit is how many previous versions of the file are kept.
const HistoryLimit = 10

// maxFileSize is the largest file read, and so the largest written.
const maxFileSize = 1 << 20

// ErrConflict means the file changed on disk since the caller last read it.
var ErrConflict = errors.New("the configuration file was changed by someone else; reload it and try again")

// Store reads and writes the configuration file. Writes are atomic (temporary
// file + rename), keep the previous versions in a history directory and are
// refused when the file changed since the caller read it.
type Store struct {
	Path       string
	HistoryDir string

	mu      sync.Mutex
	hash    string
	modTime time.Time
	size    int64
	now     func() time.Time // the clock for history names (tests)
}

// NewStore returns a store for path, keeping history in <dir>/history.
func NewStore(path string) *Store {
	return &Store{Path: path, HistoryDir: filepath.Join(filepath.Dir(path), "history")}
}

// Snapshot is one loaded version of the file.
type Snapshot struct {
	Config   *Config
	Doc      *Document
	Hash     string
	Warnings []string
}

// HashOf returns the identifier the store uses for file contents.
func HashOf(src []byte) string {
	sum := sha256.Sum256(src)
	return hex.EncodeToString(sum[:])
}

// Load reads, parses and validates the file.
func (s *Store) Load() (*Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked()
}

func (s *Store) loadLocked() (*Snapshot, error) {
	src, fi, err := readFile(s.Path)
	if err != nil {
		return nil, err
	}
	cfg, doc, warns, err := Load(src)
	if err != nil {
		return nil, err
	}
	s.hash, s.modTime, s.size = HashOf(src), fi.ModTime(), fi.Size()
	return &Snapshot{Config: cfg, Doc: doc, Hash: s.hash, Warnings: warns}, nil
}

// LoadRaw reads the file without validating it and remembers it as the
// version loaded (see Changed). A cluster follower's own file is only its
// overrides, not a whole configuration.
func (s *Store) LoadRaw() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	src, fi, err := readFile(s.Path)
	if err != nil {
		return nil, err
	}
	s.hash, s.modTime, s.size = HashOf(src), fi.ModTime(), fi.Size()
	return src, nil
}

// ErrFollower is returned for a change made on a cluster follower, whose
// settings come from the primary.
var ErrFollower = errors.New("this node follows a cluster primary: change the settings there (node-specific ones in this node's own file)")

func readFile(path string) ([]byte, os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	src, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, nil, err
	}
	if len(src) > maxFileSize {
		return nil, nil, fmt.Errorf("%s is larger than 1 MiB", path)
	}
	return src, fi, nil
}

// Changed reports whether the file on disk differs from the last version this
// store loaded or wrote. It checks size and time first and only hashes when
// they differ, so it is cheap to call every few seconds.
func (s *Store) Changed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	fi, err := os.Stat(s.Path)
	if err != nil {
		return false
	}
	if fi.Size() == s.size && fi.ModTime().Equal(s.modTime) {
		return false
	}
	src, _, err := readFile(s.Path)
	if err != nil {
		return false
	}
	return HashOf(src) != s.hash
}

// Write replaces the file with src after validating it. expectedHash must be
// the hash of the version the caller edited; if the file changed since then,
// ErrConflict is returned and nothing is written. A file that is gone is
// written again: the running server may hold the only copy of its settings.
func (s *Store) Write(src []byte, expectedHash string) (*Snapshot, error) {
	snap, change, err := s.Try(src, expectedHash)
	if err != nil {
		return nil, err
	}
	change.Keep()
	return snap, nil
}

// Change is a file written by Try, until it is known whether it works.
type Change struct {
	s     *Store
	hash  string // of the file written
	saved string // the history file of the version it replaced, or ""
}

// Try is Write for a configuration that may turn out not to work: the caller
// ends it with Keep or Undo. Until then no old version is removed, so that a
// change that is refused leaves the history as it was.
func (s *Store) Try(src []byte, expectedHash string) (*Snapshot, *Change, error) {
	if len(src) > maxFileSize {
		return nil, nil, errors.New("the configuration would be larger than 1 MiB, more than is read at the next start")
	}
	cfg, doc, warns, err := Load(src)
	if err != nil {
		return nil, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, _, err := readFile(s.Path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	if err == nil && HashOf(cur) != expectedHash {
		return nil, nil, ErrConflict
	}
	change := &Change{s: s, hash: HashOf(src)}
	if err == nil {
		if change.saved, err = s.saveHistory(cur); err != nil {
			return nil, nil, fmt.Errorf("saving history: %w", err)
		}
	}
	if err := s.replaceLocked(src); err != nil {
		change.forget()
		return nil, nil, err
	}
	return &Snapshot{Config: cfg, Doc: doc, Hash: s.hash, Warnings: warns}, change, nil
}

func (s *Store) replaceLocked(src []byte) error {
	if err := writeAtomic(s.Path, src); err != nil {
		return err
	}
	fi, err := os.Stat(s.Path)
	if err != nil {
		return err
	}
	s.hash, s.modTime, s.size = HashOf(src), fi.ModTime(), fi.Size()
	return nil
}

// forget removes the replaced version from the history.
func (c *Change) forget() {
	if c.saved != "" {
		os.Remove(c.saved)
	}
}

// Keep ends a change that works: the versions past HistoryLimit go.
func (c *Change) Keep() {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	list, _ := c.s.historyLocked()
	for i := HistoryLimit; i < len(list); i++ {
		os.Remove(filepath.Join(c.s.HistoryDir, list[i].Name))
	}
}

// Undo ends a change that does not work: src, the configuration before it,
// is the file again, and the history is as before.
func (c *Change) Undo(src []byte) error {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	cur, _, err := readFile(c.s.Path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && HashOf(cur) != c.hash {
		return ErrConflict
	}
	if err := c.s.replaceLocked(src); err != nil {
		return err
	}
	c.forget()
	return nil
}

// writeAtomic writes data to a temporary file in the same directory, syncs it
// and renames it over path, keeping the original file's permissions.
func writeAtomic(path string, data []byte) error {
	mode := os.FileMode(0o640)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// HistoryEntry is one saved previous version.
type HistoryEntry struct {
	Name  string
	Saved time.Time
}

// saveHistory adds src to the history and returns its file.
func (s *Store) saveHistory(src []byte) (string, error) {
	if err := os.MkdirAll(s.HistoryDir, 0o750); err != nil {
		return "", err
	}
	list, err := s.historyLocked()
	if err != nil {
		return "", err
	}
	// Names sort by time, to the millisecond, and the newest name sorts
	// last: a version is named after the later of now and one millisecond
	// past the newest version kept. Saves within one millisecond (quick
	// edits, scripts, a restore) and a clock set back keep their order, and
	// a name freed when old versions are removed is never used again.
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	t := now().UTC().Truncate(time.Millisecond)
	if len(list) > 0 { // newest first
		if last, _ := s.historyTime(list[0].Name); !t.After(last) {
			t = last.Add(time.Millisecond)
		}
	}
	var name string
	for {
		name = filepath.Join(s.HistoryDir, s.historyPrefix()+t.Format(historyLayout)+".toml")
		if _, err := os.Lstat(name); errors.Is(err, os.ErrNotExist) {
			break
		} else if err != nil {
			return "", err // another name would not help
		}
		t = t.Add(time.Millisecond)
	}
	return name, writeAtomic(name, src)
}

const historyLayout = "20060102-150405.000"

// historyPrefix starts the names of this file's versions. Configuration
// files in one directory share the history directory.
func (s *Store) historyPrefix() string {
	return strings.TrimSuffix(filepath.Base(s.Path), filepath.Ext(s.Path)) + "-"
}

// historyTime reads the time in a version's name (<file>-<time>.toml). It
// is false for anything else: another file's version, or a path.
func (s *Store) historyTime(name string) (time.Time, bool) {
	v, ok := strings.CutPrefix(name, s.historyPrefix())
	if !ok {
		return time.Time{}, false
	}
	if v, ok = strings.CutSuffix(v, ".toml"); !ok {
		return time.Time{}, false
	}
	t, err := time.Parse(historyLayout, v)
	return t, err == nil
}

// History lists the saved versions of this file, newest first.
func (s *Store) History() ([]HistoryEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.historyLocked()
}

func (s *Store) historyLocked() ([]HistoryEntry, error) {
	ents, err := os.ReadDir(s.HistoryDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []HistoryEntry
	for _, e := range ents {
		if _, ok := s.historyTime(e.Name()); !ok || e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, HistoryEntry{Name: e.Name(), Saved: info.ModTime()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out, nil
}

// ReadHistory returns a saved version of this file.
func (s *Store) ReadHistory(name string) ([]byte, error) {
	if _, ok := s.historyTime(name); !ok {
		return nil, errors.New("invalid history entry")
	}
	return os.ReadFile(filepath.Join(s.HistoryDir, name))
}

// ClearHistory deletes every saved version of this file and returns how many
// there were. A secret taken out of the configuration (a webhook address, a key)
// otherwise stays in the last versions until ten more changes push it out.
func (s *Store) ClearHistory() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.historyLocked()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range list {
		if err := os.Remove(filepath.Join(s.HistoryDir, e.Name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return n, err
		}
		n++
	}
	return n, nil
}

// Restore makes a saved version current. The version being replaced is
// itself kept in history, so a restore can be undone.
func (s *Store) Restore(name, expectedHash string) (*Snapshot, error) {
	src, err := s.ReadHistory(name)
	if err != nil {
		return nil, err
	}
	return s.Write(src, expectedHash)
}
