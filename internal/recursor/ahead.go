package recursor

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
)

// ---- saving round trips ----
//
// Nearly all the time a lookup of a new name takes is spent waiting for
// name servers, one question after the other. What does not depend on an
// answer still awaited is asked at the same time here (a zone's keys, the
// addresses of several name servers), and what was found out about a zone
// on the way to one name is remembered for the next (where its zone cuts
// are not, whether its servers need the full name, whether they answer at
// all). None of it asks more than one question after the other would: it
// asks sooner, or not again.

// pool is what a client's lookup and the lookups made for it at the same
// time (help) may spend together, so that doing things at once gives no
// one more work to cause: questions, signature checks, and helpers.
type pool struct {
	questions atomic.Int32
	sigs      atomic.Int32
	helpers   atomic.Int32
}

const maxHelpers = 24 // per client lookup

// left is how many questions t may still send, spend takes one.
func (t *task) left() int {
	if t.pool != nil {
		return int(t.pool.questions.Load())
	}
	return t.budget
}

func (t *task) spend() {
	if t.pool != nil {
		t.pool.questions.Add(-1)
		return
	}
	t.budget--
}

// enter notes that t looks up key, or says that it already does: a loop.
// (The map is made when it is needed: an answer from the cache needs none.)
func (t *task) enter(key string) bool {
	if t.stack[key] {
		return false
	}
	if t.stack == nil {
		t.stack = map[string]bool{}
	}
	t.stack[key] = true
	return true
}

// checkSig takes one signature check, or says that there are none left.
func (t *task) checkSig() bool {
	if t.pool != nil {
		return t.pool.sigs.Add(-1) >= 0
	}
	t.sigBudget--
	return t.sigBudget >= 0
}

var lastID atomic.Uint64

// who identifies t to flights, which find out whether two lookups wait for
// each other.
func (t *task) who() uint64 {
	if t.id == 0 {
		t.id = lastID.Add(1)
	}
	return t.id
}

// help returns a task for a lookup made for t, on another goroutine, while
// t goes on: the same budget, the same view, and the same names above it.
// Nil: t has started as many as it may.
func (t *task) help() *task {
	if t.trace != nil || t.fresh {
		return nil // a trace shows one step after the other
	}
	if t.pool == nil {
		t.pool = &pool{}
		t.pool.questions.Store(int32(t.budget))
		t.pool.sigs.Store(int32(t.sigBudget))
	}
	if t.pool.helpers.Add(1) > maxHelpers {
		return nil
	}
	stack := make(map[string]bool, len(t.stack)+4)
	for k, v := range t.stack {
		stack[k] = v
	}
	return &task{pool: t.pool, depth: t.depth, stack: stack, private: t.private,
		view: t.view, pinned: t.pinned, clientView: t.clientView, gen: t.gen, epoch: t.epoch}
}

// helpTime is how long what is looked up beside a client's lookup may
// take. It has a time of its own: others may have joined it, and what it
// finds is kept for the next client even when this one is gone.
const helpTime = 5 * time.Second

// keysAhead looks up the keys of a signed zone while its servers are asked
// for the answer the keys are to check: one round trip less for every
// signed name whose zone was not asked lately. The lookup joins this one
// (zoneKeys), or finds the keys in the cache.
func (r *Recursor) keysAhead(t *task, zone string) {
	if _, exp, ok := r.keys.get(zone); ok && r.now().Before(exp) {
		return
	}
	if _, ok := r.underNTA(zone); ok {
		return
	}
	h := t.help()
	if h == nil {
		return
	}
	h.stack = nil // it stands by itself: nothing waits for it yet
	h.view, h.pinned = -1, false
	h.depth = max(h.depth, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), helpTime)
		defer cancel()
		r.zoneKeys(ctx, h, zone)
	}()
}

// askEarly asks for name/qtype now; the function it returns waits for the
// response.
func (r *Recursor) askEarly(ctx context.Context, t *task, name string, qtype uint16) func() (*response, error) {
	h := t.help()
	if h == nil {
		return nil
	}
	// (nothing here may keep t: its contents would then all move to the
	// heap, a cost on every query)
	me, helper := t.who(), h.who()
	type result struct {
		resp *response
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), helpTime)
		defer cancel()
		resp, err := r.iterate(ctx, h, name, qtype)
		ch <- result{resp, err}
	}()
	return func() (*response, error) {
		if !r.fl.waitHelpers(me, []uint64{helper}) {
			// the helper waits for what waits for this lookup, or is done
			select {
			case x := <-ch:
				return x.resp, x.err
			default:
				return nil, errLoop
			}
		}
		defer r.fl.waitHelpers(me, nil)
		select {
		case x := <-ch:
			return x.resp, x.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// lookupHosts looks up the addresses of name servers that came without
// any: of all hosts at the same time, for a client's own chain (deeper
// down one after the other, so that a tangle of zones that need each
// other's servers cannot fan out). It returns with the first address, and
// what else is there a moment later; the others are found in the cache if
// they are needed. Already-known addresses in known do not trigger the early
// return, so recovery lookups wait for a genuinely new alternative.
func (r *Recursor) lookupHosts(ctx context.Context, t *task, hosts []string, types []uint16, known []netip.Addr) []netip.Addr {
	var out []netip.Addr
	type job struct {
		host  string
		qtype uint16
	}
	var jobs []job
	for i, h := range hosts {
		for k, qt := range types {
			if i == 0 || k == 0 { // the second one's IPv6 address is not needed yet
				jobs = append(jobs, job{h, qt})
			}
		}
	}
	hasNew := func(addrs []netip.Addr) bool {
		for _, a := range addrs {
			if !slices.Contains(known, a) {
				return true
			}
		}
		return false
	}
	type found struct {
		by    uint64
		addrs []netip.Addr
	}
	ch := make(chan found, len(jobs))
	var helpers []uint64
	if t.depth == 1 && len(jobs) > 1 {
		for _, j := range jobs {
			h := t.help()
			if h == nil {
				break
			}
			helpers = append(helpers, h.who())
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), helpTime)
				defer cancel()
				ch <- found{h.id, r.hostAddrs(ctx, h, j.host, j.qtype)}
			}()
		}
	}
	if len(helpers) == 0 {
		for _, h := range hosts {
			for _, qt := range types {
				out = append(out, r.hostAddrs(ctx, t, h, qt)...)
			}
			if hasNew(out) {
				break
			}
		}
		return out
	}
	defer r.fl.waitHelpers(t.who(), nil)
	start := time.Now()
	var enough <-chan time.Time
	for len(helpers) > 0 {
		going := r.fl.waitHelpers(t.who(), slices.Clone(helpers))
		var x found
		select {
		case x = <-ch:
		default:
			if !going { // each waits for something that waits for this lookup
				return out
			}
			select {
			case x = <-ch:
			case <-enough:
				return out
			case <-ctx.Done():
				return out
			}
		}
		helpers = slices.DeleteFunc(helpers, func(h uint64) bool { return h == x.by })
		out = append(out, x.addrs...)
		if hasNew(x.addrs) && enough == nil {
			timer := time.NewTimer(max(5*time.Millisecond, time.Since(start)/8))
			defer timer.Stop()
			enough = timer.C
		}
	}
	return out
}

// hostAddrs looks up host's addresses of one family.
func (r *Recursor) hostAddrs(ctx context.Context, t *task, host string, qtype uint16) []netip.Addr {
	ans, err := r.resolve(ctx, t, host, qtype, false)
	if err != nil || ans.rcode != m.RcodeNoError {
		return nil
	}
	var out []netip.Addr
	for _, cs := range ans.chain {
		if cs.set.typ != qtype {
			continue
		}
		for _, data := range cs.set.data {
			if a, ok := netip.AddrFromSlice(data); ok {
				out = append(out, a.Unmap())
			}
		}
	}
	return out
}

// queryOnce is query, but lookups that ask the same servers for the same
// shortened name at the same time ask it once: those of a page's names
// (www, img, static.example.com) all begin with where example.com is.
// (Whole names are shared by iterate.)
func (r *Recursor) queryOnce(ctx context.Context, t *task, d *delegation, name string, qtype uint16, minimized bool) (*message, error) {
	if !minimized || !t.shared() || t.fresh || t.view >= 0 || t.trace != nil {
		return r.query(ctx, t, d, name, qtype, minimized)
	}
	own := false
	v, err := r.fl.do(ctx, t.who(), t.epoch, "q"+d.zone+"\x00"+name, func() (any, error) {
		own = true
		return r.query(ctx, t, d, name, qtype, minimized)
	})
	if err != nil {
		if !own && ctx.Err() == nil && !errors.Is(err, ErrUnreachable) {
			// the other lookup ran out of time or questions, not this one
			return r.query(ctx, t, d, name, qtype, minimized)
		}
		return nil, err
	}
	return v.(*message), nil // read only from here on
}

// ---- where zones are not cut ----
//
// With minimized names (RFC 9156), each label below the last known zone is
// a question of its own: is a zone delegated here? For a.b.c.example.com
// that is c.example.com, then b.c.example.com. Most often the answer is no,
// and for the next name below them it is still no: it is remembered as
// long as the server said (at most noCutTTL). Should a zone be delegated
// there meanwhile, the servers refer to it when asked for the longer name.
const noCutTTL = time.Hour

func (r *Recursor) noteNoCut(epoch uint64, name, zone string, msg *message) {
	ttl := uint32(300)
	for _, a := range msg.answer {
		ttl = min(ttl, a.ttl)
	}
	for _, a := range msg.authority {
		if a.typ == m.TypeSOA && len(msg.answer) == 0 && len(a.data) >= 22 {
			ttl = min(a.ttl, m.U32(a.data, len(a.data)-4))
		}
	}
	if d := min(time.Duration(ttl)*time.Second, noCutTTL); d > 0 {
		r.nocuts.setFor(epoch, name, zone, r.now().Add(d))
	}
}

// belowCuts returns the longest name above qname, at known or below it,
// down to which no zone is delegated from zone.
func (r *Recursor) belowCuts(zone, known, qname string) string {
	now := r.now()
	for n := labelCount(known) + 1; n < labelCount(qname); n++ {
		next := ancestorAt(qname, n)
		z, exp, ok := r.nocuts.get(next)
		if !ok || z != zone || !now.Before(exp) {
			break
		}
		known = next
	}
	return known
}

// Some servers do not answer, or deny, names that exist only as part of
// longer ones. Finding that out takes a question to each of a zone's
// servers, and perhaps a timeout: so when the full name was answered where
// the shortened one was not, the zone is asked for full names at once for
// a while. Its servers see no more of the name than they would have.
const fullNameTime = time.Hour

func (r *Recursor) noteFullNames(epoch uint64, zone string) {
	r.fulls.setFor(epoch, zone, struct{}{}, r.now().Add(fullNameTime))
}

func (r *Recursor) fullNames(zone string) bool {
	_, exp, ok := r.fulls.get(zone)
	return ok && r.now().Before(exp)
}

// ---- zones whose servers are all silent ----

// silentZones remembers zones none of whose servers answered, so that not
// every name in one waits for the same timeouts again (several seconds,
// and a slot of the upstream limit). After a pause one lookup tries them
// again, and the others go on failing at once until it has an answer. The
// pause grows from 2 to 30 seconds while they stay silent (RFC 9520 asks
// for one second at least, and five minutes at most).
//
// Top-level domains and the root are never held to be silent: when they
// do not answer it is the network here that is down, and they must be
// asked the moment it is back.
type silentZones struct {
	known atomic.Int32
	mu    sync.Mutex
	m     map[string]*silentZone
}

type silentZone struct {
	fails       int
	since, till time.Time
}

const (
	silentPause    = 2 * time.Second
	silentPauseMax = 30 * time.Second
	silentProbe    = 4 * time.Second // while one lookup tries, the others do not
	maxSilent      = 10000
)

var errSilent = errors.New("none of its servers answered")

// wait returns an error while zone's servers are not to be asked. probe:
// they are silent, and this lookup is the one to try them again.
func (z *silentZones) wait(zone string, now time.Time) (probe bool, err error) {
	if z.known.Load() == 0 {
		return false, nil
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	s := z.m[zone]
	if s == nil {
		return false, nil
	}
	if now.Before(s.till) {
		return false, fmt.Errorf("%w %s ago; asked again soon", errSilent, max(now.Sub(s.since), 0).Round(time.Second))
	}
	s.till = now.Add(silentProbe)
	return true, nil
}

func (z *silentZones) failed(zone string, now time.Time) {
	if labelCount(zone) <= 1 {
		return
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.m == nil {
		z.m = map[string]*silentZone{}
	}
	s := z.m[zone]
	if s == nil {
		if len(z.m) >= maxSilent {
			return
		}
		s = &silentZone{}
		z.m[zone] = s
		z.known.Store(int32(len(z.m)))
	}
	s.since = now
	s.till = now.Add(min(silentPause<<min(s.fails, 4), silentPauseMax))
	s.fails++
}

func (z *silentZones) answered(zone string) {
	if z.known.Load() == 0 {
		return
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	delete(z.m, zone)
	z.known.Store(int32(len(z.m)))
}

func (z *silentZones) sweep(now time.Time) {
	z.mu.Lock()
	defer z.mu.Unlock()
	for k, s := range z.m {
		if now.Sub(s.till) > 2*silentPauseMax {
			delete(z.m, k)
		}
	}
	z.known.Store(int32(len(z.m)))
}

// SilentZones is how many zones are known whose servers are all silent.
func (r *Recursor) SilentZones() int { return int(r.silent.known.Load()) }

func (z *silentZones) clear() {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.m = nil
	z.known.Store(0)
}

// ---- how many questions may be hedged ----

// hedgeBudget keeps hedges to one for every four questions in the long
// run, whatever happens. A few servers being slow stays far below that.
// When everything is slow, it is this machine's own line that is busy, and
// asking each question twice would only make it worse (Dean and Barroso,
// The Tail at Scale, 2013).
type hedgeBudget struct{ used atomic.Int32 }

const (
	hedgeCost  = 4
	hedgeBurst = 100 * hedgeCost
)

func (h *hedgeBudget) left() bool { return h.used.Load() < hedgeBurst }
func (h *hedgeBudget) spent()     { h.used.Add(hedgeCost) }
func (h *hedgeBudget) asked() {
	if h.used.Load() > 0 {
		h.used.Add(-1)
	}
}
