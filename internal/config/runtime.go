package config

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// RuntimeWarnings checks what only the running user can tell: whether the
// control socket's directory can be written to, and whether the hosts files
// can be read. dnsnova -t runs as the service does (with the installed
// unit, in the same sandbox), so it sees what the server will see. These
// are warnings: the server runs without the socket, and reads a hosts file
// as soon as it appears.
func RuntimeWarnings(c *Config) []string {
	var out []string
	if p := c.Admin.UnixSocket; p != "" {
		dir := filepath.Dir(p)
		// The nearest directory that exists is the one that must be
		// writable: the server creates the rest.
		for {
			if _, err := os.Stat(dir); err == nil || dir == "/" {
				break
			}
			dir = filepath.Dir(dir)
		}
		if err := unix.Access(dir, unix.W_OK|unix.X_OK); err != nil {
			out = append(out, fmt.Sprintf("admin.unix_socket: %s is not writable here, so the control socket cannot be created (with the installed service, use a path under /run/dnsnova)", dir))
		}
	}
	_, problems := LoadHostsFilesReport(c.Local.HostsFiles)
	for _, p := range problems {
		out = append(out, "local.hosts_files: "+p)
	}
	return out
}
