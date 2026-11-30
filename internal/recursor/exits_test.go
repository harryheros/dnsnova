package recursor

// Exits that change while lookups use them: a view number names an exit
// only with the exits it was taken from.

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
	"github.com/harryheros/dnsnova/internal/locality"
)

// clientAsk asks name for a client in view, as the resolver does, and
// returns the addresses answered.
func clientAsk(ctx context.Context, r *Recursor, view int, name string) ([]string, error) {
	q := buildQuery(77, dotted(name), m.TypeA, true, nil)
	q[2] |= 1
	resp, err := r.Exchange(viewCtx(ctx, r, view), q)
	if err != nil {
		return nil, err
	}
	msg, err := parseMessage(resp)
	if err != nil {
		return nil, err
	}
	return addrs(msg), nil
}

// withExits is cfg with these exits (none: private locality off).
func withExits(t *testing.T, cfg Config, lines ...string) Config {
	t.Helper()
	cfg.Locality = nil
	if len(lines) > 0 {
		exits, err := locality.ParseExits(lines)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Locality = &LocalityConfig{Exits: exits, ExitTimeout: 300 * time.Millisecond, FanoutQPS: 1000, Relearn: time.Hour}
	}
	return cfg
}

// Exits replaced, fewer, in another order and turned off while clients'
// lookups are under way: no lookup fails, and each answer is one a view
// gets. (Before 2.2.1 the server crashed: a client of the second exit,
// still in its lookup when one exit was left, indexed the new exits' fork
// with its view number.)
func TestLocalityExitsChangeDuringLookups(t *testing.T) {
	g := locNet()
	r := newGeo(t, g, func(c *LocalityConfig) { c.ExitTimeout = 50 * time.Millisecond })
	mark(r, "cdn.net")
	one := []string{"exit-a 10.66.1.2 XA"}
	layouts := [][]string{one, testExits, one, {"exit-b 10.66.2.2 XC", "exit-a 10.66.1.2 XA"}, one, nil, testExits}
	valid := map[string]bool{}
	for _, a := range geoAnswer {
		valid[a] = true
	}
	stop := make(chan struct{})
	failed := make(chan error, 1)
	var wg sync.WaitGroup
	for w := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				got, err := clientAsk(ctx, r, w%3, "site.example.com")
				cancel()
				if err == nil && (len(got) != 1 || !valid[got[0]]) {
					err = fmt.Errorf("view %d answered %v", w%3, got)
				}
				if err != nil {
					select {
					case failed <- err:
					default:
					}
					return
				}
			}
		}()
	}
	for i := range 200 {
		cfg := withExits(t, *r.cfg.Load(), layouts[i%len(layouts)]...)
		r.SetConfig(cfg)
		if cfg.Locality != nil {
			mark(r, "cdn.net") // (turned off, the zones learned are gone)
		}
		r.sets.clear() // (what was asked while off is kept for everyone)
	}
	close(stop)
	wg.Wait()
	select {
	case err := <-failed:
		t.Fatal(err)
	default:
	}
}

// A change of exits waits for the clients' lookups under the old ones: the
// lookup ends with its own exit's answer, and then the exits change.
func TestLocalityExitsChangeWaitsForLookups(t *testing.T) {
	g := locNet()
	r := newGeo(t, g, nil)
	mark(r, "cdn.net")
	cfg := withExits(t, *r.cfg.Load(), "exit-a 10.66.1.2 XA")
	changed := make(chan struct{})
	var once sync.Once
	r.send = func(ctx context.Context, addr netip.AddrPort, q []byte, tcp bool) ([]byte, error) {
		if msg, _ := parseMessage(q); msg != nil && msg.qname == dotted("site.example.com") {
			once.Do(func() {
				// the exits change while this client's lookup is on its way
				go func() { r.SetConfig(cfg); close(changed) }()
				select {
				case <-changed: // (before 2.2.1: at once)
				case <-time.After(200 * time.Millisecond):
				}
			})
		}
		return g.send(ctx, addr, q, tcp)
	}
	got, err := clientAsk(context.Background(), r, 2, "site.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{geoAnswer["exit-b"]}) {
		t.Fatalf("view 2: %v, want exit-b's answer (the exits the lookup began with)", got)
	}
	select {
	case <-changed:
	case <-time.After(2 * time.Second):
		t.Fatal("the exits did not change after the lookup")
	}
	if lc := r.loc.Load(); lc == nil || len(lc.exits) != 1 {
		t.Fatal("exits not changed")
	}
}

// A fork's other views outlive the client's lookup. When the exits change
// before they are done, what they found is kept for no view: the views of
// the new exits are others. (Before 2.2.1 a client of the new first exit got
// the old first exit's answer, or was sent to name servers near another
// exit: two.net delegates to name servers near whoever asks.)
func TestLocalityReplacedForkKeepsNothing(t *testing.T) {
	for _, name := range []string{"site.example.com", "two.example.com"} {
		t.Run(name, func(t *testing.T) {
			g := locNet()
			r := newGeo(t, g, nil)
			mark(r, "cdn.net")
			mark(r, "two.net")
			release := make(chan struct{})
			var held atomic.Bool
			r.send = func(ctx context.Context, addr netip.AddrPort, q []byte, tcp bool) ([]byte, error) {
				// exit-b's first question to the content network waits
				if e := exitOf(ctx); e != nil && e.name == "exit-b" && (addr.Addr() == cdnA || addr.Addr() == twoA) && held.CompareAndSwap(false, true) {
					<-release
				}
				return g.send(ctx, addr, q, tcp)
			}
			if got, err := clientAsk(context.Background(), r, 1, name); err != nil || !slices.Equal(got, []string{geoAnswer["exit-a"]}) {
				t.Fatalf("view 1: %v %v", got, err)
			}
			old := r.loc.Load()
			waitFor(t, "exit-b's question", held.Load)
			r.SetConfig(withExits(t, *r.cfg.Load(), "exit-b 10.66.2.2 XC", "exit-a 10.66.1.2 XA"))
			g.reset()
			close(release)
			waitFor(t, "the old exits' fork", func() bool {
				old.mu.Lock()
				defer old.mu.Unlock()
				return len(old.runs) == 0
			})
			// what is left of its view 2 (exit-b) is not asked through the
			// exit that has view 2 now, and nothing of it is kept
			if c := g.counts(); c["exit-a"] != 0 {
				t.Errorf("the old fork asked through the new exits: %v", c)
			}
			if n := r.lsets.len(); n != 0 {
				t.Errorf("the old fork's answers kept for the new exits (%d)", n)
			}
			// view 1 is exit-b now, view 2 exit-a
			for view, want := range []string{"server", "exit-b", "exit-a"} {
				got, err := clientAsk(context.Background(), r, view, name)
				if err != nil || !slices.Equal(got, []string{geoAnswer[want]}) {
					t.Errorf("view %d: %v %v, want %s's answer", view, got, err, want)
				}
			}
		})
	}
}

// Answers kept for every view of the old exits, put back after the change
// (as a fork finishing just then would), are not given for the views of
// the new ones.
func TestLocalityOldExitsAnswersNotServed(t *testing.T) {
	g := locNet()
	r := newGeo(t, g, nil)
	mark(r, "cdn.net")
	if got, err := clientAsk(context.Background(), r, 1, "site.example.com"); err != nil || !slices.Equal(got, []string{geoAnswer["exit-a"]}) {
		t.Fatalf("view 1: %v %v", got, err)
	}
	key := tkey(dotted("edge.cdn.net"), m.TypeA)
	waitFor(t, "the fork's answers", func() bool { _, _, ok := r.lsets.get(key); return ok })
	le, exp, _ := r.lsets.get(key)
	r.SetConfig(withExits(t, *r.cfg.Load(), "exit-b 10.66.2.2 XC", "exit-a 10.66.1.2 XA"))
	r.lsets.set(key, le, exp)
	if got, err := clientAsk(context.Background(), r, 1, "site.example.com"); err != nil || !slices.Equal(got, []string{geoAnswer["exit-b"]}) {
		t.Fatalf("view 1 (exit-b now): %v %v, want exit-b's answer", got, err)
	}
}

// A measurement through an exit replaced since it was picked is refused,
// not made from elsewhere. (Before 2.2.1 it went through whichever exit
// had its view number now, or from the server when none had.)
func TestLocalityMeasureThroughReplacedExit(t *testing.T) {
	g := locNet()
	r := newGeo(t, g, nil)
	picked := r.loc.Load().exits[1] // exit-b, as ExchangeExit picks it
	r.SetConfig(withExits(t, *r.cfg.Load(), "exit-a 10.66.1.2 XA"))
	q := buildQuery(77, dotted("site.example.com"), m.TypeA, true, nil)
	q[2] |= 1
	if _, err := r.answerQuery(context.Background(), q, true, picked); err == nil {
		t.Fatal("measured through an exit no longer there")
	}
}

// An exit no longer used opens no sockets for what was still asking
// through it: nothing would close them. (Before 2.2.1 each such question
// could leave sockets, and their readers, behind.)
func TestExitPoolClosedOpensNoSockets(t *testing.T) {
	p := &sockPool{exit: true}
	p.local[0] = netip.MustParseAddr("127.0.0.1")
	p.closeAll()
	s, _, err := p.get(netip.MustParseAddrPort("127.0.0.1:53"), []byte{0, 1})
	if err == nil {
		s.conn.Close()
		t.Fatal("a socket opened for an exit no longer used")
	}
}

// A lookup made for the views of other exits (the resolver's settings
// changing meanwhile) gets the server's own answer and is discarded: its
// view number may name another exit here.
func TestLocalityViewsOfOtherExitsDiscarded(t *testing.T) {
	g := locNet()
	r := newGeo(t, g, nil)
	mark(r, "cdn.net")
	ask := func(x *locality.Variants) []string {
		t.Helper()
		q := buildQuery(77, dotted("site.example.com"), m.TypeA, true, nil)
		q[2] |= 1
		resp, err := r.Exchange(locality.WithVariants(context.Background(), x), q)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := parseMessage(resp)
		if err != nil {
			t.Fatal(err)
		}
		return addrs(msg)
	}
	other := &locality.Variants{View: 2, Layout: "exit-b exit-a"}
	if got := ask(other); !slices.Equal(got, []string{geoAnswer["server"]}) || !other.Discarded() || other.Get() != nil {
		t.Fatalf("other exits' view: %v, discarded %v", got, other.Discarded())
	}
	these := &locality.Variants{View: 2, Layout: r.loc.Load().layout}
	if got := ask(these); !slices.Equal(got, []string{geoAnswer["exit-b"]}) || these.Discarded() || len(these.Get()) != 3 {
		t.Fatalf("these exits' view: %v, discarded %v, %d variants", got, these.Discarded(), len(these.Get()))
	}
}
