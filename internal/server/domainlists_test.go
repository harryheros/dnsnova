package server

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
	"github.com/harryheros/dnsnova/internal/dnstest"
	"github.com/harryheros/dnsnova/internal/insight"
)

// A private server's lists show what one device asked for (a home with
// one device, or a router asking for everyone, used to see them empty).
// stats.domain_lists = false stops the counting and forgets what was
// counted; turned on again, the lists start empty. Other configuration
// changes keep them.
func TestDomainListsPrivateAndOff(t *testing.T) {
	auth := dnstest.Serve(t)
	path := filepath.Join(t.TempDir(), "dnsnova.toml")
	writeConfig(t, path, auth.Addr, "\n[access]\nallow = [\"127.0.0.0/8\"]\n")
	src := mustRead(t, path)
	src = strings.Replace(src, `mode = "public"`, `mode = "private"`, 1)
	if err := os.WriteFile(path, []byte(src), 0o640); err != nil {
		t.Fatal(err)
	}
	s := newServer(t, path)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Shutdown)
	udp, _, _, _ := s.Addrs()
	ask := func(id uint16, name string, qtype uint16) {
		t.Helper()
		if _, err := udpAsk(t, udp[0], dnstest.Query(id, name, qtype, true, false), 2*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	names := func(l []insight.Entry) []string {
		var out []string
		for _, e := range l {
			out = append(out, e.Name)
		}
		slices.Sort(out)
		return out
	}

	// one device (127.0.0.1): its domains and its reverse lookups are listed
	ask(1, "www.one.example", m.TypeA)
	ask(2, "1.0.0.10.in-addr.arpa", m.TypePTR) // a private reverse zone: NXDOMAIN here
	tops := s.Tops(time.Hour)
	if got := names(tops.Domains); !slices.Equal(got, []string{"in-addr.arpa (reverse lookups)", "one.example"}) {
		t.Fatalf("top domains: %q", got)
	}
	if got := names(tops.NXDomains); !slices.Equal(got, []string{"in-addr.arpa (reverse lookups)"}) {
		t.Fatalf("not found: %q", got)
	}
	if tops.ListMin != 0 || tops.ListBy != "" || !tops.DomainLists || !s.PublicStatus().DomainLists {
		t.Fatalf("private, on: %d %q %v %v", tops.ListMin, tops.ListBy, tops.DomainLists, s.PublicStatus().DomainLists)
	}

	apply := func(src string) {
		t.Helper()
		if _, err := s.ApplyConfig([]byte(src), s.Snapshot().Hash); err != nil {
			t.Fatal(err)
		}
	}
	// another change keeps what is counted
	src = mustRead(t, path)
	apply(src + "\n[cache]\nsize = 5000\n")
	if got := names(s.Tops(time.Hour).Domains); len(got) != 2 {
		t.Fatalf("after another change: %q", got)
	}

	// off: forgotten at once, nothing counted
	src = mustRead(t, path)
	apply(src + "\n[stats]\ndomain_lists = false\n")
	ask(3, "www.two.example", m.TypeA)
	ask(4, "2.0.0.10.in-addr.arpa", m.TypePTR)
	tops = s.Tops(time.Hour)
	if len(tops.Domains)+len(tops.NXDomains) != 0 || tops.DomainLists || s.PublicStatus().DomainLists {
		t.Fatalf("off: %+v %v", tops, s.PublicStatus().DomainLists)
	}

	// on again: empty until asked
	src = regexp.MustCompile(`domain_lists = false`).ReplaceAllString(mustRead(t, path), "domain_lists = true")
	apply(src)
	if tops := s.Tops(time.Hour); len(tops.Domains)+len(tops.NXDomains) != 0 || !tops.DomainLists {
		t.Fatalf("on again, before any query: %+v", tops)
	}
	ask(5, "www.three.example", m.TypeA)
	if got := names(s.Tops(time.Hour).Domains); !slices.Equal(got, []string{"three.example"}) {
		t.Fatalf("on again: %q", got)
	}
}

// A public server still lists a domain only once 5 networks asked for it:
// one client is not enough, and the overview is told the rule.
func TestDomainListsPublicThreshold(t *testing.T) {
	auth := dnstest.Serve(t)
	path := filepath.Join(t.TempDir(), "dnsnova.toml")
	writeConfig(t, path, auth.Addr, "")
	s := newServer(t, path)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Shutdown)
	udp, _, _, _ := s.Addrs()
	for i := range 3 {
		if _, err := udpAsk(t, udp[0], dnstest.Query(uint16(i), "www.one.example", m.TypeA, true, false), 2*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	tops := s.Tops(time.Hour)
	if len(tops.Domains) != 0 || tops.ListMin != insight.MinNetworks || tops.ListBy != "networks" || !tops.DomainLists {
		t.Fatalf("public: %+v", tops)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Not Found lists names that do not exist, not names a filter blocked:
// those are answered NXDOMAIN too, and with filtering on they filled the
// list with ad domains, as if they had failed. Top Domains counts both.
func TestNotFoundLeavesOutBlocked(t *testing.T) {
	auth := dnstest.Serve(t)
	path := filepath.Join(t.TempDir(), "dnsnova.toml")
	writeConfig(t, path, auth.Addr, "\n[access]\nallow = [\"127.0.0.0/8\"]\n\n[clients]\ngroups = [\"home 127.0.0.0/8 block=ads.example\"]\n")
	src := strings.Replace(mustRead(t, path), `mode = "public"`, `mode = "private"`, 1)
	if err := os.WriteFile(path, []byte(src), 0o640); err != nil {
		t.Fatal(err)
	}
	s := newServer(t, path)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Shutdown)
	udp, _, _, _ := s.Addrs()
	for i, name := range []string{"track.ads.example", "nothing.invalid"} {
		resp, err := udpAsk(t, udp[0], dnstest.Query(uint16(i), name, m.TypeA, true, false), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if rc := dnstest.Parse(t, resp).Rcode; rc != m.RcodeNXDomain {
			t.Fatalf("%s: rcode %d", name, rc)
		}
	}
	tops := s.Tops(time.Hour)
	var nx, all []string
	for _, e := range tops.NXDomains {
		nx = append(nx, e.Name)
	}
	for _, e := range tops.Domains {
		all = append(all, e.Name)
	}
	slices.Sort(all)
	if !slices.Equal(nx, []string{"nothing.invalid"}) || !slices.Equal(all, []string{"ads.example", "nothing.invalid"}) {
		t.Fatalf("not found %q, top domains %q", nx, all)
	}
}
