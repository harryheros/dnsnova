package main

import (
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestMemoryLimit(t *testing.T) {
	const mib = 1 << 20
	write := func(path, s string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	proc, cg := t.TempDir(), t.TempDir()
	if n := memoryLimit(proc, cg); n != math.MaxInt64 {
		t.Fatalf("nothing known: %d", n)
	}
	write(proc+"/meminfo", "MemTotal:        1048576 kB\nMemFree:          512000 kB\n")
	if n := memoryLimit(proc, cg); n != 768*mib {
		t.Fatalf("1 GiB: %d MiB", n/mib)
	}
	write(proc+"/self/cgroup", "0::/system.slice/dnsnova.service\n")
	write(cg+"/system.slice/dnsnova.service/memory.max", "max\n")
	write(cg+"/system.slice/memory.max", "max\n")
	if n := memoryLimit(proc, cg); n != 768*mib {
		t.Fatalf("no limit of its own: %d MiB", n/mib)
	}
	write(cg+"/system.slice/dnsnova.service/memory.max", "268435456\n")
	if n := memoryLimit(proc, cg); n != 192*mib {
		t.Fatalf("256 MiB for the service: %d MiB", n/mib)
	}
	write(cg+"/system.slice/memory.max", "134217728\n")
	if n := memoryLimit(proc, cg); n != 96*mib {
		t.Fatalf("128 MiB for all services: %d MiB", n/mib)
	}
}
