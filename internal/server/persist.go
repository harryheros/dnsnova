package server

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/harryheros/dnsnova/internal/config"
)

// cacheFile holds the answer cache across restarts (cache.persist), in
// data_dir.
const cacheFile = "cache.bin"

// cacheSaveEvery is how often the cache is saved while running, so a crash
// or power cut loses at most this much.
const cacheSaveEvery = 10 * time.Minute

var cacheSaveMu sync.Mutex // one save or removal at a time

func (s *Server) cachePath(c *config.Config) string {
	return filepath.Join(s.effectiveDataDir(c), cacheFile)
}

// serversFile keeps what recursion learned about name servers (how fast
// each answers, and quirks) with the cache: addresses and timings only.
const serversFile = "servers.bin"

func (s *Server) serversPath(c *config.Config) string {
	return filepath.Join(s.effectiveDataDir(c), serversFile)
}

// tldsFile keeps, beside it, where the top-level domains are (com, org):
// the first lookups after a restart then need not ask the root.
const tldsFile = "tlds.bin"

func (s *Server) tldsPath(c *config.Config) string {
	return filepath.Join(s.effectiveDataDir(c), tldsFile)
}

// loadServers teaches recursion what it knew about name servers before
// the restart, when the cache is kept. Like the cache, a damaged file is
// only logged.
func (s *Server) loadServers(c *config.Config) {
	if !c.PersistCache() || s.Rec == nil {
		return
	}
	f, err := os.Open(s.serversPath(c))
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		s.Log.Warn("name server file not loaded", "err", err)
		return
	}
	defer f.Close()
	n, err := s.Rec.LoadServers(f)
	if err != nil {
		s.Log.Warn("could not load saved name server statistics; DNSNova will measure response times again", "file", s.serversPath(c), "err", err)
		return
	}
	if n > 0 {
		s.Log.Info("name servers remembered", "servers", n)
	}
}

// loadTLDs does the same for the top-level domains.
func (s *Server) loadTLDs(c *config.Config) {
	if !c.PersistCache() || s.Rec == nil {
		return
	}
	f, err := os.Open(s.tldsPath(c))
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	n := 0
	if err == nil {
		defer f.Close()
		n, err = s.Rec.LoadTLDs(f)
	}
	if err != nil {
		s.Log.Warn("could not load the saved top-level domains; DNSNova will ask the root for them again", "file", s.tldsPath(c), "err", err)
		return
	}
	if n > 0 {
		s.Log.Info("top-level domains remembered", "domains", n)
	}
}

// loadCache fills the answer cache from the file saved last time, when
// the cache is kept (Config.PersistCache). A damaged or unreadable file is only logged: the
// cache then starts empty, as without the setting.
func (s *Server) loadCache(c *config.Config) {
	if !c.PersistCache() {
		if err := s.dropCacheFile(c); err != nil {
			s.cacheDropPending.Store(true)
		}
		return
	}
	f, err := os.Open(s.cachePath(c))
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		s.Log.Warn("cache file not loaded", "err", err)
		return
	}
	defer f.Close()
	start := time.Now()
	n, err := s.res.LoadCache(f)
	if err != nil {
		s.Log.Warn("cache file not loaded: the cache starts empty", "file", s.cachePath(c), "err", err)
		return
	}
	s.Log.Info("cache loaded", "entries", n, "took", time.Since(start).Round(time.Millisecond).String())
}

// saveCache writes the answer cache to data_dir when it is kept:
// to a temporary file (mode 0600) that then replaces the old one, so a
// crash while saving leaves the previous file.
func (s *Server) saveCache() error {
	cacheSaveMu.Lock()
	defer cacheSaveMu.Unlock()
	// Read with the lock held: should the cache no longer be kept, this sees
	// it, or the removal that follows (Apply) finds what is written here.
	st := s.state.Load()
	if st == nil || s.res == nil || !st.cfg.PersistCache() {
		return nil
	}
	if err := s.removeUnfinished(st.cfg); err != nil {
		return err
	}
	if err := writeFileAtomic(s.cachePath(st.cfg), func(w io.Writer) error { _, err := s.res.SaveCache(w); return err }); err != nil {
		return err
	}
	if s.Rec == nil {
		return nil
	}
	if localityOn(st.cfg) {
		if err := writeFileAtomic(s.zonesPath(st.cfg), func(w io.Writer) error { _, err := s.Rec.SaveZones(w); return err }); err != nil {
			return err
		}
	} else if err := remove(s.zonesPath(st.cfg)); err != nil {
		return err
	}
	if err := writeFileAtomic(s.tldsPath(st.cfg), func(w io.Writer) error { _, err := s.Rec.SaveTLDs(w); return err }); err != nil {
		return err
	}
	return writeFileAtomic(s.serversPath(st.cfg), func(w io.Writer) error { _, err := s.Rec.SaveServers(w); return err })
}

// writeFileAtomic writes path through a temporary file (mode 0600) that
// then replaces it, so a crash while writing leaves the previous file.
func writeFileAtomic(path string, write func(io.Writer) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), tempPattern(path))
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := write(tmp); err != nil {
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
	return os.Rename(tmp.Name(), path)
}

// tempPattern names the temporary files of writeFileAtomic for path.
func tempPattern(path string) string { return "." + filepath.Base(path) + ".tmp-*" }

// savedFiles are the files saved with the cache (cache.persist).
func (s *Server) savedFiles(c *config.Config) []string {
	return []string{s.cachePath(c), s.serversPath(c), s.tldsPath(c), s.zonesPath(c)}
}

// remove deletes a file; one that is not there is no error. (Looked for
// after the error: on a read-only disk, deleting nothing fails as well.)
func remove(path string) error {
	err := os.Remove(path)
	if err == nil {
		return nil
	}
	if _, gone := os.Lstat(path); errors.Is(gone, os.ErrNotExist) {
		return nil
	}
	return err
}

// removeUnfinished deletes what a save cut short left behind (a crash, a
// power cut): temporary files with the same names in them as the cache.
// (cacheSaveMu is held: none is being written.)
func (s *Server) removeUnfinished(c *config.Config) error {
	var errs []error
	for _, path := range s.savedFiles(c) {
		left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), tempPattern(path))) // (the pattern is valid)
		for _, f := range left {
			errs = append(errs, remove(f))
		}
	}
	return errors.Join(errs...)
}

// dropCacheFile removes a saved cache: when it is not kept, names that
// were looked up are not left on disk. What could not be removed is logged
// and returned.
func (s *Server) dropCacheFile(c *config.Config) error {
	cacheSaveMu.Lock()
	defer cacheSaveMu.Unlock()
	_, missing := os.Lstat(s.cachePath(c))
	errs := []error{s.removeUnfinished(c)}
	for _, path := range s.savedFiles(c) {
		errs = append(errs, remove(path))
	}
	err := errors.Join(errs...)
	if err != nil {
		s.Log.Warn("saved cache not removed: names that were looked up are still on disk", "err", err)
	} else if missing == nil {
		s.Log.Info("saved cache removed", "file", s.cachePath(c))
	}
	return err
}

// cacheSaver saves the cache every cacheSaveEvery until the server stops
// (Shutdown saves it one last time).
func (s *Server) cacheSaver() {
	t := time.NewTicker(cacheSaveEvery)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			if err := s.saveCache(); err != nil {
				s.Log.Warn("cache not saved", "err", err)
			}
		}
	}
}
