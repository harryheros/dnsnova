package insight

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The archive keeps every query on disk for a number of days, for networks
// that must be able to tell later which device looked up what (an office's
// security team, an audit). It is off unless the administrator turns it on.
//
// One file per day (UTC), named 2006-01-02.tsv while it is written and
// gzipped once the day is over. Each line is one query, tab-separated:
//
//	time (RFC 3339, ms)  client  protocol  name  type  result  from  ms  filtered  group
//
// Names are written as in a zone file: bytes that are not printable, and
// backslashes, as \DDD. The files are plain text, so grep, zgrep and log
// shippers read them as they are.
//
// Whether whole client addresses are kept applies to queries written from
// then on: turning it off does not rewrite the files written before, which
// keep their addresses until they are deleted. So that what is on disk is
// stated as it is, the last day written with whole addresses is kept in the
// file .full-ip in the directory (empty: none on disk), and found by
// reading the files once when it is missing (an archive from before 2.0.1).

// ArchiveDir is the directory under data_dir.
const ArchiveDir = "querylog"

// fullMarker names the file with the last day written with whole addresses.
const fullMarker = ".full-ip"

// archiveQueue is how many queries may wait for the writer; beyond it,
// queries are dropped from the archive (and counted), never delayed.
const archiveQueue = 1 << 16

// ArchiveSettings configure the archive.
type ArchiveSettings struct {
	Dir    string // data_dir/querylog
	Days   int    // 0: off, and the files are deleted
	FullIP bool   // keep whole client addresses
}

type queuedQuery struct {
	query Query
	epoch uint64
}

// Archive writes queries to disk. Safe for concurrent use.
type Archive struct {
	// Log, when set, is told of files that could not be deleted.
	Log *slog.Logger

	mu        sync.Mutex // set, w, f, day
	set       ArchiveSettings
	ch        chan queuedQuery
	epoch     atomic.Uint64
	w         *bufio.Writer
	f         *os.File
	day       string
	on        atomic.Bool
	full      atomic.Bool  // set.FullIP, read on every query
	cmu       sync.RWMutex // compression takes Lock; searches take RLock
	searchSem chan struct{}
	pending   atomic.Int64 // queued and not yet written
	dropped   atomic.Uint64
	retired   atomic.Uint64
	written   atomic.Uint64
	errs      atomic.Uint64
	lastErr   atomic.Pointer[string]
	sweepErr  string // guarded by mu
	now       func() time.Time
	// fullLast: the last day written with whole client addresses ("" for
	// none), once known (fullKnown); a scan of the files finds it when the
	// marker is missing (scanning: the directory being scanned)
	fullLast  string
	fullKnown bool
	scanWant  string        // a directory to scan, for Run to start
	scanning  string        // the directory being scanned
	scanErr   string        // the last scan could not read a file (tried again hourly)
	scanKick  chan struct{} // to Run: a scan is wanted
	scans     sync.WaitGroup
	stopping  atomic.Bool // Run is ending: a scan gives up
}

// NewArchive returns a stopped archive; Configure turns it on.
func NewArchive() *Archive {
	return &Archive{
		ch:        make(chan queuedQuery, archiveQueue),
		now:       time.Now,
		scanKick:  make(chan struct{}, 1),
		searchSem: make(chan struct{}, 8),
	}
}

// Run writes queued queries until ctx is done, flushing every second and
// removing old files every hour.
func (a *Archive) Run(ctx context.Context) {
	a.stopping.Store(false)
	a.startScan()
	flush := time.NewTicker(time.Second)
	defer flush.Stop()
	sweep := time.NewTicker(time.Hour)
	defer sweep.Stop()
	a.Sweep()
	for {
		select {
		case <-ctx.Done():
			a.stopping.Store(true)
			a.scans.Wait()
			a.drain()
			a.mu.Lock()
			a.closeLocked()
			a.mu.Unlock()
			return
		case q := <-a.ch:
			if testHookWriterTook != nil {
				testHookWriterTook()
			}
			a.mu.Lock()
			a.consumeLocked(q)
			a.pending.Add(-1)
			a.mu.Unlock()
		case <-flush.C:
			a.mu.Lock()
			a.flushLocked()
			a.mu.Unlock()
		case <-sweep.C:
			a.Sweep()
		case <-a.scanKick:
			a.startScan()
		}
	}
}

// Test hooks, nil outside tests: the writer has taken a record and not yet
// locked; drain has just let go of the lock.
var testHookWriterTook, testHookDrainUnlocked func()

// drain writes everything queued so far, including a record the writer
// has taken but not yet written (for at most a second).
func (a *Archive) drain() {
	a.drainCtx(context.Background())
}

// drainCtx drains at most the records queued when called, stopping early if
// ctx is canceled or the 1s bound expires so sustained write pressure cannot
// starve callers.
func (a *Archive) drainCtx(ctx context.Context) {
	deadline := time.Now().Add(time.Second)
	budget := a.pending.Load()
	if budget < 0 {
		budget = 0
	}
	drained := int64(0)
	for {
		if ctx.Err() != nil {
			return
		}
		a.mu.Lock()
		for drained < budget || budget == 0 {
			select {
			case q := <-a.ch:
				a.consumeLocked(q)
				a.pending.Add(-1)
				drained++
				if budget == 0 && drained >= 1024 {
					goto flushed
				}
			default:
				goto flushed
			}
		}
	flushed:
		a.flushLocked()
		// Checked before letting go of the lock: the writer may have written a
		// record it had taken (it lowers pending under the lock) after this
		// flush otherwise, and that record would stay in the buffer.
		done := a.pending.Load() <= 0 || (budget > 0 && drained >= budget)
		a.mu.Unlock()
		if testHookDrainUnlocked != nil {
			testHookDrainUnlocked()
		}
		if done || ctx.Err() != nil || time.Now().After(deadline) {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

// Configure applies new settings. Turning the archive off deletes its
// files; fewer days delete the files past them.
func (a *Archive) Configure(s ArchiveSettings) {
	a.mu.Lock()
	wasFull := a.on.Load() && a.set.FullIP
	moved := s.Dir != a.set.Dir
	if moved || s.Days <= 0 {
		a.closeLocked()
		a.fullLast, a.fullKnown, a.scanErr = "", false, ""
	}
	a.set = s
	a.full.Store(s.FullIP)
	on := s.Days > 0 && s.Dir != ""
	a.on.Store(on)
	if !on || moved {
		a.epoch.Add(1)
	}
	scan := false
	if on {
		if !a.fullKnown && a.scanning != s.Dir && a.scanWant != s.Dir {
			if day, ok := readMarker(s.Dir); ok {
				a.fullLast, a.fullKnown = day, true
			} else if files, _ := a.files(s.Dir); len(files) == 0 {
				a.fullKnown = true // nothing written yet
				writeMarker(s.Dir, a.fullLast)
			} else {
				a.scanWant, scan = s.Dir, true
			}
		}
		// whole addresses are written today, or were until now (and queries
		// queued with them are written now)
		if s.FullIP || wasFull {
			a.noteFullLocked(a.now().UTC().Format(time.DateOnly))
		}
	}
	a.mu.Unlock()
	if scan { // Run starts it, and waits for it when it ends
		select {
		case a.scanKick <- struct{}{}:
		default:
		}
	}
	a.Sweep()
}

// startScan starts the scan wanted, if any, in the background.
func (a *Archive) startScan() {
	a.mu.Lock()
	defer a.mu.Unlock()
	dir := a.scanWant
	if dir == "" || a.scanning != "" || dir != a.set.Dir {
		return
	}
	a.scanWant, a.scanning = "", dir
	a.scans.Add(1)
	go func() { defer a.scans.Done(); a.scanFull(dir) }()
}

// noteFullLocked records that day has whole client addresses on disk.
func (a *Archive) noteFullLocked(day string) {
	if day > a.fullLast {
		a.fullLast = day
		if a.fullKnown {
			writeMarker(a.set.Dir, day)
		}
	}
}

// readMarker reads the marker: a day, or empty for none. A marker that is
// missing or unreadable is not known (ok false): the files are read again.
func readMarker(dir string) (day string, ok bool) {
	b, err := os.ReadFile(filepath.Join(dir, fullMarker))
	if err != nil {
		return "", false
	}
	day = strings.TrimSpace(string(b))
	if day == "" {
		return "", true
	}
	if _, err := time.Parse(time.DateOnly, day); err != nil {
		return "", false
	}
	return day, true
}

// writeMarker replaces the marker atomically: a crash leaves the old one
// or the new one, never part of either.
func writeMarker(dir, day string) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	tmp := filepath.Join(dir, fullMarker+".tmp")
	if err := os.WriteFile(tmp, []byte(day+"\n"), 0o600); err != nil {
		os.Remove(tmp)
		return
	}
	if err := os.Rename(tmp, filepath.Join(dir, fullMarker)); err != nil {
		os.Remove(tmp)
	}
}

// scanFull finds the last day with whole client addresses in the files of
// an archive that has no marker, reading them newest first and stopping
// at the first such address.
func (a *Archive) scanFull(dir string) {
	found, done, failed := "", true, ""
	files, err := a.files(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		done, failed = false, err.Error()
	}
	for _, f := range files {
		if !done || (found != "" && f.Day <= found) {
			break
		}
		full, err := a.hasFullAddress(dir, f)
		switch {
		case errors.Is(err, errScanStopped):
			done = false // read again at the next start
		case err != nil:
			done, failed = false, f.Name+": "+err.Error() // not known: never taken as none
		case full:
			found = f.Day
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.scanning == dir {
		a.scanning = ""
	}
	if a.set.Dir != dir || !a.on.Load() {
		return
	}
	if failed != "" {
		a.scanErr = failed
	}
	if !done {
		return
	}
	if found > a.fullLast {
		a.fullLast = found
	}
	a.fullKnown, a.scanErr = true, ""
	writeMarker(dir, a.fullLast)
}

var errScanStopped = errors.New("stopped")

// hasFullAddress reports whether a day's file has a query with a whole
// client address: shortened ones end in ".x" (IPv4) or are a network
// (IPv6). A plain file compressed meanwhile is read compressed; a file
// deleted meanwhile has none. Any other failure to read it is an error.
func (a *Archive) hasFullAddress(dir string, af ArchiveFile) (bool, error) {
	f, err := os.Open(filepath.Join(dir, af.Name))
	if errors.Is(err, os.ErrNotExist) && !af.Gzip {
		af.Gzip = true
		f, err = os.Open(filepath.Join(dir, af.Day+".tsv.gz"))
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	var r io.Reader = f
	if af.Gzip {
		zr, err := gzip.NewReader(f)
		if err != nil {
			return false, err
		}
		defer zr.Close()
		r = zr
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for n := 0; sc.Scan(); n++ {
		if n%4096 == 0 && a.stopping.Load() {
			return false, errScanStopped
		}
		_, rest, ok := strings.Cut(sc.Text(), "\t")
		if !ok {
			continue
		}
		client, _, _ := strings.Cut(rest, "\t")
		if client != "" && !strings.HasSuffix(client, ".x") && !strings.Contains(client, "/") {
			return true, nil
		}
	}
	return false, sc.Err()
}

// On reports whether queries are being archived.
func (a *Archive) On() bool { return a.on.Load() }

// Add queues one query. ip is the client's address; it is shortened
// unless whole addresses are kept.
func (a *Archive) Add(q Query, ip netip.Addr) {
	epoch := a.epoch.Load()
	if !a.on.Load() {
		return
	}
	if a.full.Load() {
		q.Client = ip.Unmap().String()
	} else {
		q.Client = Mask(ip)
	}
	a.pending.Add(1)
	select {
	case a.ch <- queuedQuery{query: q, epoch: epoch}:
	default:
		a.pending.Add(-1)
		a.dropped.Add(1)
	}
}

// Recheck under mu, including records already taken by the writer.
func (a *Archive) consumeLocked(item queuedQuery) {
	if item.epoch != a.epoch.Load() {
		a.retired.Add(1)
		return
	}
	a.writeLocked(item.query)
}

// writeLocked appends q to the file of its day, opening (and finishing
// the previous day's file) as the day changes.
func (a *Archive) writeLocked(q Query) {
	if !a.on.Load() {
		return
	}
	day := q.Time.UTC().Format(time.DateOnly)
	if a.w != nil && day < a.day {
		// A query from just before midnight that reached the writer late:
		// it goes in the open file (its line has its own time), never
		// reopening a day that may be compressed already.
		day = a.day
	}
	if day != a.day || a.w == nil {
		prev := a.day
		a.closeLocked()
		if err := os.MkdirAll(a.set.Dir, 0o700); err != nil {
			a.fail(err)
			return
		}
		f, err := os.OpenFile(filepath.Join(a.set.Dir, day+".tsv"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			a.fail(err)
			return
		}
		a.f, a.w, a.day = f, bufio.NewWriterSize(f, 64<<10), day
		if a.full.Load() {
			a.noteFullLocked(day)
		}
		if prev != "" && prev < day {
			go a.compress(prev)
		}
	}
	a.w.WriteString(formatLine(q))
	a.written.Add(1)
}

func (a *Archive) flushLocked() {
	if a.w != nil {
		if err := a.w.Flush(); err != nil {
			a.fail(err)
		}
	}
}

func (a *Archive) closeLocked() {
	a.flushLocked()
	if a.f != nil {
		a.f.Close()
	}
	a.f, a.w, a.day = nil, nil, ""
}

func (a *Archive) fail(err error) {
	a.errs.Add(1)
	s := err.Error()
	a.lastErr.Store(&s)
}

// compress gzips the finished file of day and removes the plain one.
func (a *Archive) compress(day string) {
	a.cmu.Lock()
	defer a.cmu.Unlock()
	a.mu.Lock()
	dir := a.set.Dir
	a.mu.Unlock()
	if dir == "" {
		return
	}
	src := filepath.Join(dir, day+".tsv")
	in, err := os.Open(src)
	if err != nil {
		return
	}
	defer in.Close()
	out, err := os.CreateTemp(dir, day+".tsv.gz.tmp*")
	if err != nil {
		a.fail(err)
		return
	}
	tmp := out.Name()
	zw := gzip.NewWriter(out)
	_, err = io.Copy(zw, in)
	if err == nil {
		err = zw.Close()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		a.fail(err)
		return
	}
	dst := filepath.Join(dir, day+".tsv.gz")
	if _, err := os.Stat(dst); err == nil {
		// The day was compressed already (lines written to it after a
		// restart): add them as another gzip member, which readers join.
		err := appendFile(dst, tmp)
		os.Remove(tmp)
		if err != nil {
			a.fail(err)
			return
		}
	} else if err := os.Rename(tmp, dst); err != nil {
		a.fail(err)
		return
	}
	os.Remove(src)
}

// appendFile adds the contents of src to the end of dst.
func appendFile(dst, src string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// removeFile is os.Remove; tests replace it.
var removeFile = os.Remove

// Sweep deletes files older than the days kept (all of them when off) and
// compresses finished days left plain, as after a crash. What it cannot
// delete is logged, and tried again every hour (Run).
func (a *Archive) Sweep() {
	if err := a.sweep(); err != nil && a.Log != nil {
		a.Log.Warn("query archive: files past their time could not be deleted and are still on disk; tried again every hour", "err", err)
	}
}

func (a *Archive) sweep() error {
	a.mu.Lock()
	s, today := a.set, a.now().UTC().Format(time.DateOnly)
	on := a.on.Load()
	a.mu.Unlock()
	if s.Dir == "" {
		return nil
	}
	var errs []error
	remove := func(name string) {
		path := filepath.Join(s.Dir, name)
		if err := removeFile(path); err != nil {
			// (on a read-only disk, deleting what is not there fails as well)
			if _, gone := os.Lstat(path); !errors.Is(gone, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	a.cmu.Lock() // no compression is writing its temporary file now
	if ents, err := os.ReadDir(s.Dir); err == nil {
		for _, e := range ents {
			if day, _, ok := strings.Cut(e.Name(), ".tsv.gz.tmp"); ok && len(day) == len(time.DateOnly) {
				remove(e.Name()) // left by a crash
			}
		}
	}
	a.cmu.Unlock()
	files, err := a.files(s.Dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err) // what is there is not known
	}
	first := a.now().UTC().AddDate(0, 0, -(s.Days - 1)).Format(time.DateOnly)
	for _, f := range files {
		switch {
		case !on || f.Day < first:
			remove(f.Name)
		case !f.Gzip && f.Day < today && !a.writing(f.Day):
			a.compress(f.Day)
		}
	}
	if !on {
		remove(fullMarker)
		os.Remove(s.Dir) // only if empty
		joined := errors.Join(errs...)
		a.mu.Lock()
		if a.set.Dir == s.Dir {
			if joined != nil {
				a.sweepErr = joined.Error()
			} else {
				a.sweepErr = ""
			}
		}
		a.mu.Unlock()
		return joined
	}
	// the last file with whole addresses deleted: none are on disk now
	joined := errors.Join(errs...)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.set.Dir == s.Dir {
		if joined != nil {
			a.sweepErr = joined.Error()
		} else {
			a.sweepErr = ""
		}
	}
	if a.set.Dir == s.Dir && !a.fullKnown && a.scanning == "" && a.scanWant == "" {
		a.scanWant = s.Dir // a scan that failed: tried again
		select {
		case a.scanKick <- struct{}{}:
		default:
		}
	}
	if a.set.Dir == s.Dir && a.fullKnown && a.fullLast != "" && !a.set.FullIP && !a.hasDayLocked(a.fullLast) {
		a.fullLast = ""
		writeMarker(s.Dir, "")
	}
	return joined
}

// hasDayLocked reports whether a file of day or an earlier one is on disk.
// If the directory cannot be read, it returns true conservatively so historical
// full-IP presence is not cleared without evidence.
func (a *Archive) hasDayLocked(day string) bool {
	files, err := a.files(a.set.Dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return true
	}
	for _, f := range files {
		if f.Day <= day {
			return true
		}
	}
	return false
}

func (a *Archive) writing(day string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.day == day
}

// ArchiveFile is one day's file.
type ArchiveFile struct {
	Name string `json:"name"`
	Day  string `json:"day"`
	Size int64  `json:"size"`
	Gzip bool   `json:"gzip"`
}

// Files lists the archive's files, newest first.
func (a *Archive) Files() []ArchiveFile {
	a.mu.Lock()
	dir := a.set.Dir
	a.mu.Unlock()
	files, _ := a.files(dir)
	return files
}

func (a *Archive) files(dir string) ([]ArchiveFile, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return []ArchiveFile{}, err
	}
	out := []ArchiveFile{}
	for _, e := range ents {
		day, gz, ok := archiveName(e.Name())
		if !ok || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return out, err
		}
		out = append(out, ArchiveFile{Name: e.Name(), Day: day, Size: info.Size(), Gzip: gz})
	}
	slices.SortFunc(out, func(x, y ArchiveFile) int { return strings.Compare(y.Name, x.Name) })
	return out, nil
}

// archiveName parses "2006-01-02.tsv" and "2006-01-02.tsv.gz".
func archiveName(n string) (day string, gz bool, ok bool) {
	base, gz := strings.CutSuffix(n, ".gz")
	day, ok = strings.CutSuffix(base, ".tsv")
	if !ok {
		return "", false, false
	}
	if _, err := time.Parse(time.DateOnly, day); err != nil {
		return "", false, false
	}
	return day, gz, true
}

// OpenFile opens one of the archive's files by name, for download.
func (a *Archive) OpenFile(name string) (*os.File, error) {
	if _, _, ok := archiveName(name); !ok {
		return nil, os.ErrNotExist
	}
	a.drain() // what is queued belongs in today's file
	a.mu.Lock()
	dir := a.set.Dir
	a.mu.Unlock()
	if dir == "" {
		return nil, os.ErrNotExist
	}
	return os.Open(filepath.Join(dir, name))
}

// ArchiveState describes the archive.
type ArchiveState struct {
	On     bool `json:"on"`
	Days   int  `json:"days"`
	FullIP bool `json:"full_ip"` // queries are written with whole client addresses
	// FullIPOnDisk: files on disk have whole client addresses, being
	// written now or kept from before full_ip was turned off; FullIPUntil
	// is then the day the last of those is deleted ("" while full_ip is on)
	FullIPOnDisk bool   `json:"full_ip_on_disk"`
	FullIPUntil  string `json:"full_ip_until,omitempty"`
	// FullIPCheck: with full_ip off, the files from before the marker are
	// "checking" (read once after an upgrade) or "failed" (one could not be
	// read; tried again hourly): until then, whole addresses may be on disk
	FullIPCheck string `json:"full_ip_check,omitempty"`
	Written     uint64 `json:"written"` // since the start
	Dropped     uint64 `json:"dropped"` // the writer could not keep up
	Errors      uint64 `json:"errors"`
	LastErr     string `json:"last_error,omitempty"`
	Bytes       int64  `json:"bytes"` // on disk
	Files       int    `json:"files"`
}

// State describes the archive now.
func (a *Archive) State() ArchiveState {
	a.mu.Lock()
	s, last, known, scanErr, sweepErr := a.set, a.fullLast, a.fullKnown, a.scanErr, a.sweepErr
	a.mu.Unlock()
	st := ArchiveState{On: a.on.Load(), Days: s.Days, FullIP: s.FullIP && a.on.Load(),
		Written: a.written.Load(), Dropped: a.dropped.Load(), Errors: a.errs.Load()}
	st.FullIPOnDisk = st.FullIP
	if p := a.lastErr.Load(); p != nil {
		st.LastErr = *p
	}
	if st.LastErr == "" && sweepErr != "" {
		st.LastErr = sweepErr
	}
	for _, f := range a.Files() {
		st.Bytes += f.Size
		st.Files++
		if !st.FullIP && last != "" && f.Day <= last {
			st.FullIPOnDisk = true
		}
	}
	if st.FullIPOnDisk && !st.FullIP && st.On {
		if d, err := time.Parse(time.DateOnly, last); err == nil {
			st.FullIPUntil = d.AddDate(0, 0, s.Days).Format(time.DateOnly)
		}
	}
	if !st.FullIP && st.Files > 0 {
		if !st.On && sweepErr != "" {
			st.FullIPCheck = "failed"
		} else if st.On && !known {
			st.FullIPCheck = "checking"
			if scanErr != "" {
				st.FullIPCheck = "failed"
			}
		}
	}
	return st
}

// ---- search ----

// ArchiveQuery selects queries from the archive.
type ArchiveQuery struct {
	Day    string // one day (2006-01-02), or "" for every day
	Name   string // the name contains this
	Client string // the client starts with this
	Group  string // the client's group is this
	Result string // "", "blocked" or "error" (anything but NOERROR)
	Limit  int
}

// ErrSearchTimeout ends a search that took too long; what was found is
// returned with it.
var ErrSearchTimeout = errors.New("the search took too long; narrow it to one day or a longer part of the name")

// Search returns up to q.Limit matching queries, newest first.
func (a *Archive) Search(ctx context.Context, q ArchiveQuery) ([]Query, error) {
	q.Name = strings.ToLower(strings.TrimSpace(q.Name))
	q.Client = strings.TrimSpace(q.Client)
	if a.searchSem != nil {
		select {
		case a.searchSem <- struct{}{}:
			defer func() { <-a.searchSem }()
		case <-ctx.Done():
			return nil, ErrSearchTimeout
		}
	}
	a.drainCtx(ctx)
	if ctx.Err() != nil {
		return nil, ErrSearchTimeout
	}
	// Concurrent searches share RLock while excluding compression, so a day
	// is never seen twice across plain and compressed files.
	a.cmu.RLock()
	defer a.cmu.RUnlock()
	a.mu.Lock()
	dir := a.set.Dir
	a.mu.Unlock()
	files, err := a.files(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("cannot list the query archive")
	}
	out := []Query{}
	for _, f := range files {
		if q.Day != "" && f.Day != q.Day {
			continue
		}
		found, err := searchFile(ctx, filepath.Join(dir, f.Name), f.Gzip, q, q.Limit-len(out))
		out = append(out, found...)
		if err != nil {
			if ctx.Err() != nil {
				return out, ErrSearchTimeout
			}
			return out, err
		}
		if len(out) >= q.Limit {
			break
		}
	}
	return out, nil
}

// searchFile returns the last limit matching lines of one file, newest
// first.
func searchFile(ctx context.Context, path string, gz bool, q ArchiveQuery, limit int) ([]Query, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil // compressed or removed meanwhile
		}
		return nil, err
	}
	defer f.Close()
	var r io.Reader = f
	if gz {
		zr, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		r = zr
	}
	var newest newestN
	newest.n = limit
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for n := 0; sc.Scan(); n++ {
		if n&255 == 0 && ctx.Err() != nil {
			return newest.sorted(), ctx.Err()
		}
		line := sc.Text()
		if q.Name != "" && !strings.Contains(strings.ToLower(line), q.Name) {
			continue // cheap test first; checked on the field below
		}
		rec, ok := parseLine(line)
		if !ok || !q.match(rec) {
			continue
		}
		newest.add(rec)
	}
	return newest.sorted(), sc.Err()
}

// newestN keeps the n newest queries seen (a min-heap on time): lines can
// be a little out of order, so the last lines are not always the newest.
type newestN struct {
	n int
	h []Query
}

func (k *newestN) add(q Query) {
	if k.n <= 0 {
		return
	}
	if len(k.h) < k.n {
		k.h = append(k.h, q)
		for i := len(k.h) - 1; i > 0; {
			p := (i - 1) / 2
			if !k.h[i].Time.Before(k.h[p].Time) {
				break
			}
			k.h[i], k.h[p] = k.h[p], k.h[i]
			i = p
		}
		return
	}
	if !q.Time.After(k.h[0].Time) {
		return // older than every one kept
	}
	k.h[0] = q
	for i := 0; ; {
		l, small := 2*i+1, i
		if l < len(k.h) && k.h[l].Time.Before(k.h[small].Time) {
			small = l
		}
		if r := l + 1; r < len(k.h) && k.h[r].Time.Before(k.h[small].Time) {
			small = r
		}
		if small == i {
			break
		}
		k.h[i], k.h[small] = k.h[small], k.h[i]
		i = small
	}
}

// sorted returns what was kept, newest first.
func (k *newestN) sorted() []Query {
	out := slices.Clone(k.h)
	slices.SortStableFunc(out, func(x, y Query) int { return y.Time.Compare(x.Time) })
	return out
}

func (q ArchiveQuery) match(r Query) bool {
	switch {
	case q.Name != "" && !strings.Contains(r.Name, q.Name):
		return false
	case q.Client != "" && !strings.HasPrefix(r.Client, q.Client):
		return false
	case q.Group != "" && r.Group != q.Group:
		return false
	case q.Result == "blocked" && !strings.HasPrefix(r.Source, "blocked"):
		return false
	case q.Result == "error" && r.Rcode == "NOERROR":
		return false
	}
	return true
}

// ---- lines ----

func formatLine(q Query) string {
	var b strings.Builder
	b.Grow(96)
	b.WriteString(q.Time.UTC().Format("2006-01-02T15:04:05.000Z"))
	for _, s := range []string{q.Client, q.Proto, escapeName(q.Name), q.Type, q.Rcode, q.Source,
		strconv.FormatFloat(q.MS, 'f', 1, 64)} {
		b.WriteByte('\t')
		b.WriteString(s)
	}
	b.WriteByte('\t')
	if q.Filtered {
		b.WriteByte('1')
	} else {
		b.WriteByte('0')
	}
	b.WriteByte('\t')
	b.WriteString(q.Group)
	b.WriteByte('\n')
	return b.String()
}

func parseLine(line string) (Query, bool) {
	f := strings.Split(line, "\t")
	if len(f) != 10 {
		return Query{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, f[0])
	if err != nil {
		return Query{}, false
	}
	ms, _ := strconv.ParseFloat(f[7], 64)
	return Query{Time: t, Client: f[1], Proto: f[2], Name: f[3], Type: f[4], Rcode: f[5], Source: f[6], MS: ms, Filtered: f[8] == "1", Group: f[9]}, true
}

// escapeName writes bytes that are not printable ASCII, and backslashes,
// as \DDD, so a name can never break a line or a field.
func escapeName(s string) string {
	clean := true
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c >= 0x7f || c == '\\' {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c >= 0x7f || c == '\\' {
			fmt.Fprintf(&b, "\\%03d", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}
