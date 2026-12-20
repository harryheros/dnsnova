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
		if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSocket == 0 {
			out = append(out, fmt.Sprintf("admin.unix_socket: %s already exists and is not a socket, so the control socket cannot be created", p))
		} else {
			dir := filepath.Dir(p)
			// The nearest path that exists must be a writable directory:
			// the server creates any missing subdirectories beneath it.
			var dfi os.FileInfo
			for {
				var serr error
				dfi, serr = os.Stat(dir)
				if serr == nil || dir == "/" {
					break
				}
				dir = filepath.Dir(dir)
			}
			if dfi != nil && !dfi.IsDir() {
				out = append(out, fmt.Sprintf("admin.unix_socket: %s is not a directory, so the control socket cannot be created", dir))
			} else if err := unix.Access(dir, unix.W_OK|unix.X_OK); err != nil {
				out = append(out, fmt.Sprintf("admin.unix_socket: %s is not writable here, so the control socket cannot be created (with the installed service, use a path under /run/dnsnova)", dir))
			}
		}
	}
	_, problems := LoadHostsFilesReport(c.Local.HostsFiles)
	for _, p := range problems {
		out = append(out, "local.hosts_files: "+p)
	}
	return out
}
