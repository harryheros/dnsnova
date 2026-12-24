package main

import (
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
)

// limitMemory tells the runtime how much memory there is, so that on a
// small server garbage is collected sooner as the limit comes near, rather
// than the kernel ending the process (Go lets the heap double by itself
// before it collects). Three quarters of what the machine has, or of what
// the service or container may use. It changes nothing while there is
// room. GOMEMLIMIT, when set, is left as it is.
func limitMemory() int64 {
	if os.Getenv("GOMEMLIMIT") != "" {
		return 0
	}
	n := memoryLimit("/proc", "/sys/fs/cgroup")
	if n == math.MaxInt64 {
		return 0
	}
	debug.SetMemoryLimit(n)
	return n
}

func memoryLimit(proc, cgroup string) int64 {
	least := int64(math.MaxInt64)
	note := func(s string, unit int64) {
		if n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil && n > 0 && n < least/unit {
			least = n * unit
		}
	}
	if b, err := os.ReadFile(filepath.Join(proc, "meminfo")); err == nil {
		for line := range strings.Lines(string(b)) {
			if v, ok := strings.CutPrefix(line, "MemTotal:"); ok {
				note(strings.TrimSuffix(strings.TrimSpace(v), "kB"), 1024)
			}
		}
	}
	// this process's control group and those above it ("0::/system.slice/x")
	if b, err := os.ReadFile(filepath.Join(proc, "self", "cgroup")); err == nil {
		for line := range strings.Lines(string(b)) {
			dir, ok := strings.CutPrefix(strings.TrimSpace(line), "0::")
			for ok {
				if b, err := os.ReadFile(filepath.Join(cgroup, dir, "memory.max")); err == nil {
					note(string(b), 1) // "max": no limit, and no number
				}
				if dir == "/" || dir == "." || dir == "" {
					break
				}
				dir = filepath.Dir(dir)
			}
		}
	}
	if least == math.MaxInt64 {
		return least
	}
	return least / 4 * 3
}
