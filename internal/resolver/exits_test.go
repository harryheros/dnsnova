package resolver

// Exits that change while lookups use them: answers kept per view belong
// to the exits they were asked for.

import (
	"context"
	"sync"
	"testing"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
	"github.com/harryheros/dnsnova/internal/dnstest"
	"github.com/harryheros/dnsnova/internal/locality"
	"github.com/harryheros/dnsnova/internal/stats"
)

// holdUp is geoUp whose first lookup of vary.test waits for release.
type holdUp struct {
	*geoUp
	once    sync.Once
	held    chan struct{}
	release chan struct{}
}

func (h *holdUp) Exchange(ctx context.Context, req []byte) ([]byte, error) {
	if q, _, err := m.ParseQuery(req); err == nil && m.NameString(q.Name) == "vary.test." {
		h.once.Do(func() {
			close(h.held)
			<-h.release
		})
	}
	return h.geoUp.Exchange(ctx, req)
}

func mapper(t *testing.T, lines ...string) *locality.Mapper {
	t.Helper()
	exits, err := locality.ParseExits(lines)
	if err != nil {
		t.Fatal(err)
	}
	return locality.NewMapper(exits)
}

// The exits change order while a lookup is upstream: the change waits for
// it, then forgets what it kept per view. (Before 2.2.1 the lookup kept
// its variants after they were forgotten, and a client got another exit's
// answer from the cache: view 2 is exit a now, not b.)
func TestLocalityVariantsOfOldExitsNotKept(t *testing.T) {
	g := &geoUp{calls: map[int]int{}, missing: -1, ttlByVar: []uint32{300, 300, 300}}
	h := &holdUp{geoUp: g, held: make(chan struct{}), release: make(chan struct{})}
	s := settings()
	s.Locality = mapper(t, "a 10.66.1.2 10.1.0.0/16", "b 10.66.2.2 10.2.0.0/16")
	r := New(s, h, stats.New())
	q := dnstest.Query(1, "vary.test", m.TypeA, false, false)
	done := make(chan Result)
	go func() { done <- r.ResolveOpts(q, Opts{Client: clientA}) }()
	<-h.held
	s2 := settings()
	s2.Locality = mapper(t, "b 10.66.2.2 10.2.0.0/16", "a 10.66.1.2 10.1.0.0/16")
	changed := make(chan struct{})
	go func() { r.SetSettings(s2); close(changed) }()
	select {
	case <-changed: // (before 2.2.1: at once)
	case <-time.After(100 * time.Millisecond):
	}
	close(h.release)
	<-done
	select {
	case <-changed:
	case <-time.After(2 * time.Second):
		t.Fatal("the settings did not change after the lookup")
	}
	if res := r.ResolveOpts(q, Opts{Client: clientA}); res.Status != "miss" {
		t.Fatalf("%s: an answer kept for the old exits' views", res.Status)
	}
}

// What the recursion discards (asked for the views of other exits) is the
// client's answer only: given, and kept for no one.
func TestLocalityDiscardedNotKept(t *testing.T) {
	r, g, _ := localityTest(t, true)
	g.discard = true
	q := dnstest.Query(1, "vary.test", m.TypeA, false, false)
	for i := range 2 {
		res := r.ResolveOpts(q, Opts{Client: clientB})
		if a, _ := lastA(t, res.Resp); a != "1.0.0.0" || res.Status != "miss" {
			t.Fatalf("lookup %d: %s %s", i+1, a, res.Status)
		}
	}
	if g.calls[2] != 2 {
		t.Fatalf("asked %v", g.calls)
	}
}
