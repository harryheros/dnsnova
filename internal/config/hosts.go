package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
)

const maxHostsFileBytes = 4 << 20 // 4 MiB per hosts file

// ParseHostsFile parses a standard /etc/hosts-style file ("<ip> <name> [alias...]").
// Comments starting with '#' and malformed lines or host names are skipped.
func ParseHostsFile(r io.Reader) []LocalRecord {
	recs, _ := parseHostsFile(r)
	return recs
}

// parseHostsFile is ParseHostsFile that also says why it stopped early: a
// line longer than the scanner takes ends the reading.
func parseHostsFile(r io.Reader) ([]LocalRecord, error) {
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
		first := true
		for _, rawName := range fields[1:] {
			name := strings.ToLower(strings.TrimSuffix(rawName, "."))
			if !validLocalHostName(name) {
				continue
			}
			out = append(out, LocalRecord{Name: name, Addr: a, Alias: !first})
			first = false
		}
	}
	return out, sc.Err()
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
	recs, _ := LoadHostsFilesReport(paths)
	return recs
}

// LoadHostsFilesReport is LoadHostsFiles that also lists what went wrong,
// one sentence per file, so a mistyped path or a cut-off file is reported
// instead of silently answering nothing.
func LoadHostsFilesReport(paths []string) (recs []LocalRecord, problems []string) {
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			if os.IsNotExist(err) {
				problems = append(problems, fmt.Sprintf("hosts file %s does not exist (yet)", p))
			} else {
				problems = append(problems, fmt.Sprintf("hosts file %s cannot be read: %v", p, err))
			}
			continue
		}
		if fi.IsDir() {
			problems = append(problems, fmt.Sprintf("hosts file %s cannot be read: is a directory", p))
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			problems = append(problems, fmt.Sprintf("hosts file %s cannot be read: %v", p, err))
			continue
		}
		r, perr := parseHostsFile(f)
		f.Close()
		recs = append(recs, r...)
		switch {
		case errors.Is(perr, bufio.ErrTooLong):
			problems = append(problems, fmt.Sprintf("hosts file %s has a line longer than 256 KiB; the rest of the file is ignored", p))
		case perr != nil:
			problems = append(problems, fmt.Sprintf("hosts file %s cannot be read: %v", p, perr))
		case fi.Size() > maxHostsFileBytes:
			problems = append(problems, fmt.Sprintf("hosts file %s is larger than 4 MiB; only its first 4 MiB are used", p))
		}
	}
	return recs, problems
}
