package config

import (
	"bufio"
	"io"
	"net/netip"
	"os"
	"strings"
)

const maxHostsFileBytes = 4 << 20 // 4 MiB per hosts file

// ParseHostsFile parses a standard /etc/hosts-style file ("<ip> <name> [alias...]").
// Comments starting with '#' and malformed lines or host names are skipped.
func ParseHostsFile(r io.Reader) []LocalRecord {
	var out []LocalRecord
	sc := bufio.NewScanner(io.LimitReader(r, maxHostsFileBytes))
	sc.Buffer(make([]byte, 0, 64*1024), 256*1024)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		a, err := netip.ParseAddr(fields[0])
		if err != nil || a.Zone() != "" {
			continue
		}
		a = a.Unmap()
		for _, rawName := range fields[1:] {
			name := strings.ToLower(strings.TrimSuffix(rawName, "."))
			if !validLocalHostName(name) {
				continue
			}
			out = append(out, LocalRecord{Name: name, Addr: a})
		}
	}
	return out
}

func validLocalHostName(name string) bool {
	if name == "" || len(name) > 253 || strings.Contains(name, "*") {
		return false
	}
	for _, l := range strings.Split(name, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return false
		}
	}
	return true
}

// LoadHostsFiles reads all existing hosts files in paths and returns their
// combined LocalRecords. Missing or unreadable files are skipped so startup
// succeeds before a DHCP daemon creates its first lease hosts file.
func LoadHostsFiles(paths []string) []LocalRecord {
	var out []LocalRecord
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		out = append(out, ParseHostsFile(f)...)
		f.Close()
	}
	return out
}
