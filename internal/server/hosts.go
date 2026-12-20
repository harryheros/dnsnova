package server

import (
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/harryheros/dnsnova/internal/admin"
	"github.com/harryheros/dnsnova/internal/config"
	"github.com/harryheros/dnsnova/internal/resolver"
)

// hostsInfo is what the hosts files gave at their last reading: how many
// names, and what went wrong (each problem is logged once, when it starts).
type hostsInfo struct {
	mu       sync.Mutex
	names    int
	problems []string
}

func (h *hostsInfo) set(recs []config.LocalRecord, problems []string, log *slog.Logger) {
	names := map[string]bool{}
	for _, r := range recs {
		names[r.Name] = true
	}
	h.mu.Lock()
	old := h.problems
	h.names, h.problems = len(names), problems
	h.mu.Unlock()
	for _, p := range problems {
		if !slices.Contains(old, p) && log != nil {
			log.Warn(p)
		}
	}
}

// HostsFiles describes local.hosts_files for the admin interface.
func (s *Server) HostsFiles() admin.HostsFiles {
	s.hosts.mu.Lock()
	defer s.hosts.mu.Unlock()
	files := 0
	if st := s.state.Load(); st != nil {
		files = len(st.cfg.Local.HostsFiles)
	}
	return admin.HostsFiles{Files: files, Names: s.hosts.names, Problems: slices.Clone(s.hosts.problems)}
}

func hostsFingerprint(paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	var b strings.Builder
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil {
			readable := !fi.IsDir() && unix.Access(p, unix.R_OK) == nil
			fmt.Fprintf(&b, "%s:%d:%d:%v:%t;", p, fi.ModTime().UnixNano(), fi.Size(), fi.Mode(), readable)
		} else {
			fmt.Fprintf(&b, "%s:missing;", p)
		}
	}
	return b.String()
}

// watchHostsFiles polls local.hosts_files every 2 seconds and atomically
// reloads local DNS records + reverse PTR entries whenever a file changes.
func (s *Server) watchHostsFiles(initial string) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	last := initial
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			st := s.state.Load()
			if st == nil || len(st.cfg.Local.HostsFiles) == 0 {
				last = ""
				continue
			}
			fp := hostsFingerprint(st.cfg.Local.HostsFiles)
			if fp != last {
				recs, _ := config.ParseLocalRecords(st.cfg.Local.Records)
				hosts, problems := config.LoadHostsFilesReport(st.cfg.Local.HostsFiles)
				ln := resolver.NewLocalNames(append(recs, hosts...))
				s.mu.Lock()
				if s.state.Load() == st {
					last = fp
					s.hosts.set(hosts, problems, s.Log)
					s.res.SetLocalNames(ln)
				}
				s.mu.Unlock()
			}
		}
	}
}
