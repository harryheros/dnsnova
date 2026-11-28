package tlsmgr

import (
	"context"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// A change prepared but not committed (its listeners could not be opened)
// changes nothing: the certificate in use stays, without a gap, and files
// renewed later, dated between the old files and the others, are loaded.
func TestUncommittedChangeChangesNothing(t *testing.T) {
	base := time.Now().Truncate(time.Second)
	dirA, dirB := t.TempDir(), t.TempDir()
	ca, ka := selfSigned(t, dirA, "a.test", base.Add(48*time.Hour))
	cb, kb := selfSigned(t, dirB, "b.test", base.Add(48*time.Hour))
	at := func(when time.Time, files ...string) {
		for _, f := range files {
			if err := os.Chtimes(f, when, when); err != nil {
				t.Fatal(err)
			}
		}
	}
	at(base.Add(-3*time.Hour), ca, ka)
	at(base.Add(-1*time.Hour), cb, kb)

	m := newManager(t, t.TempDir())
	if err := m.Configure(Settings{Mode: ModeFiles, CertFile: ca, KeyFile: ka}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []Settings{{Mode: ModeFiles, CertFile: cb, KeyFile: kb}, {Mode: ModeOff}} {
		if _, err := m.Prepare(s); err != nil {
			t.Fatal(err)
		}
		if st := m.Status(); st.Mode != ModeFiles || st.Names[0] != "a.test" || !m.Ready() {
			t.Fatalf("a prepared %s change took effect: %+v", s.Mode, st)
		}
	}
	// the files are renewed, dated between the old files and the others
	selfSigned(t, dirA, "a2.test", base.Add(72*time.Hour))
	at(base.Add(-2*time.Hour), ca, ka)
	m.tick(context.Background())
	if st := m.Status(); st.Names[0] != "a2.test" {
		t.Fatalf("renewed files not loaded: %+v", st)
	}
	// and a change whose files are unusable is refused before anything changes
	if _, err := m.Prepare(Settings{Mode: ModeFiles, CertFile: cb, KeyFile: filepath.Join(dirB, "missing.pem")}); err == nil {
		t.Fatal("a missing key accepted")
	}
	if st := m.Status(); st.Names[0] != "a2.test" {
		t.Fatalf("after a refused change: %+v", st)
	}
}

// hookTransport calls before on the first request to the ACME server.
type hookTransport struct {
	once   sync.Once
	before func()
}

func (h *hookTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	h.once.Do(h.before)
	return http.DefaultTransport.RoundTrip(r)
}

// A certificate requested for settings no longer in force (another
// configuration applied, or one rolled back, while it was issued) is not
// used, and neither is its failure; for the same names it is.
func TestIssueAfterSettingsChanged(t *testing.T) {
	ca := newFakeCA(t)
	ca.target = freePort(t)
	acme := func(name string) Settings {
		return Settings{Mode: ModeACME, Domains: []string{name}, IPs: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
			Directory: ca.url("/dir"), Challenge: HTTP01, HTTPListen: ca.target}
	}
	dir := t.TempDir()
	cf, kf := selfSigned(t, dir, "files.test", time.Now().Add(48*time.Hour))

	for _, tc := range []struct {
		name  string
		then  Settings
		names string // served afterwards
	}{
		{"to certificate files", Settings{Mode: ModeFiles, CertFile: cf, KeyFile: kf}, "files.test,127.0.0.1"},
		{"to other names", acme("other.example.test"), ""},
		{"same names again", acme("dns.example.test"), "dns.example.test,192.0.2.53"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newManager(t, t.TempDir())
			if err := m.Configure(acme("dns.example.test")); err != nil {
				t.Fatal(err)
			}
			m.HTTP = &http.Client{Transport: &hookTransport{before: func() {
				if err := m.Configure(tc.then); err != nil {
					t.Error(err)
				}
			}}}
			m.tick(context.Background())
			st := m.Status()
			if got := strings.Join(st.Names, ","); got != tc.names {
				t.Fatalf("serving %q, want %q (%+v)", got, tc.names, st)
			}
			if st.LastError != "" || (tc.names == "" && !st.LastAttempt.IsZero()) {
				t.Fatalf("status of the earlier request kept: %+v", st)
			}
			stored := filepath.Join(m.Dir, "certs", "cert.pem")
			if _, err := os.Stat(stored); (err == nil) != strings.HasPrefix(tc.names, "dns.") {
				t.Fatalf("stored certificate: %v", err)
			}
		})
	}
}

// A request that fails with challenge settings changed meanwhile (same
// names, same ACME server) does not delay the new ones: no backoff, and
// the next check runs now and succeeds.
func TestFailureWithEarlierChallengeSettings(t *testing.T) {
	ca := newFakeCA(t)
	ca.target = freePort(t)
	s := Settings{Mode: ModeACME, Domains: []string{"dns.example.test"}, Directory: ca.url("/dir"), Challenge: HTTP01}
	old, fixed := s, s
	old.HTTPListen = freePort(t) // the CA never reaches it: validation fails
	fixed.HTTPListen = ca.target
	m := newManager(t, t.TempDir())
	if err := m.Configure(old); err != nil {
		t.Fatal(err)
	}
	<-m.kick
	m.HTTP = &http.Client{Transport: &hookTransport{before: func() {
		if err := m.Configure(fixed); err != nil {
			t.Error(err)
		}
	}}}
	m.tick(context.Background())
	if st := m.Status(); st.LastError != "" || !st.NextAttempt.IsZero() || st.Ready {
		t.Fatalf("the earlier settings' failure counted: %+v", st)
	}
	select {
	case <-m.kick:
	default:
		t.Fatal("the new settings wait for the next minute")
	}
	m.tick(context.Background())
	if st := m.Status(); !st.Ready || st.LastError != "" {
		t.Fatalf("with the new settings: %+v", st)
	}
}
