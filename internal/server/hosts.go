package server

import (
	"fmt"
	"os"
	"strings"
	"time"
)

func hostsFingerprint(paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	var b strings.Builder
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil {
			fmt.Fprintf(&b, "%s:%d:%d;", p, fi.ModTime().UnixNano(), fi.Size())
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
				last = fp
				s.res.SetLocalNames(localNames(st.cfg))
			}
		}
	}
}
