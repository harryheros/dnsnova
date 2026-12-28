package recursor

import (
	"context"
	"errors"
	"hash/maphash"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// ttlMap is a bounded map whose entries expire. When a shard is full a few
// random entries are sampled and the one expiring first is evicted.
type ttlMap[V any] struct {
	seed   maphash.Seed
	shards [64]ttlShard[V]
	// epoch is Recursor.epoch, for the maps ClearCache empties; else nil
	epoch *atomic.Uint64
}

type ttlShard[V any] struct {
	mu  sync.Mutex
	m   map[string]ttlItem[V]
	max int
}

type ttlItem[V any] struct {
	v      V
	expire time.Time
}

func newTTLMap[V any](limit int) *ttlMap[V] {
	t := &ttlMap[V]{seed: maphash.MakeSeed()}
	for i := range t.shards {
		t.shards[i].m = map[string]ttlItem[V]{}
		t.shards[i].max = max(limit/len(t.shards), 16)
	}
	return t
}

// setLimit changes the capacity. What is over it goes now, whichever (it is
// asked for again if need be), not when a lookup next needs the room. The
// rest moves to a new map: one that had many more would keep its size.
func (t *ttlMap[V]) setLimit(limit int) {
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.Lock()
		s.max = max(limit/len(t.shards), 16)
		if len(s.m) > s.max {
			kept := make(map[string]ttlItem[V], s.max)
			for k, it := range s.m {
				if len(kept) == s.max {
					break
				}
				kept[k] = it
			}
			s.m = kept
		}
		s.mu.Unlock()
	}
}

func (t *ttlMap[V]) shard(k string) *ttlShard[V] {
	return &t.shards[maphash.String(t.seed, k)%uint64(len(t.shards))]
}

// get returns the value and its expiration, also when expired (callers decide).
func (t *ttlMap[V]) get(k string) (V, time.Time, bool) {
	s := t.shard(k)
	s.mu.Lock()
	it, ok := s.m[k]
	s.mu.Unlock()
	return it.v, it.expire, ok
}

func (t *ttlMap[V]) set(k string, v V, expire time.Time) {
	s := t.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.set(k, v, expire)
}

// setFor is set for what a lookup of that epoch found: nothing, once the
// caches were cleared since it began. (Looked at with the shard locked:
// ClearCache raises the epoch first and empties the shards after, so it
// finds what was added just before.)
func (t *ttlMap[V]) setFor(epoch uint64, k string, v V, expire time.Time) {
	s := t.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	if epoch == t.epoch.Load() {
		s.set(k, v, expire)
	}
}

func (s *ttlShard[V]) set(k string, v V, expire time.Time) {
	if _, ok := s.m[k]; !ok && len(s.m) >= s.max {
		var victim string
		var first time.Time
		n := 0
		for key, it := range s.m { // map iteration order is random
			if n == 0 || it.expire.Before(first) {
				victim, first = key, it.expire
			}
			if n++; n >= 8 {
				break
			}
		}
		delete(s.m, victim)
	}
	s.m[k] = ttlItem[V]{v, expire}
}

func (t *ttlMap[V]) len() int {
	n := 0
	for i := range t.shards {
		t.shards[i].mu.Lock()
		n += len(t.shards[i].m)
		t.shards[i].mu.Unlock()
	}
	return n
}

// each calls fn for every entry. (fn must not use the map.)
func (t *ttlMap[V]) each(fn func(k string, v V, expire time.Time)) {
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.Lock()
		for k, it := range s.m {
			fn(k, it.v, it.expire)
		}
		s.mu.Unlock()
	}
}

// sweep removes entries that expired more than grace ago.
func (t *ttlMap[V]) sweep(now time.Time, grace time.Duration) {
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.Lock()
		for k, it := range s.m {
			if now.Sub(it.expire) > grace {
				delete(s.m, k)
			}
		}
		s.mu.Unlock()
	}
}

func (t *ttlMap[V]) clear() {
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.Lock()
		s.m = map[string]ttlItem[V]{}
		s.mu.Unlock()
	}
}

func tkey(name string, t uint16) string { return name + string([]byte{0, byte(t >> 8), byte(t)}) }

// ---- what the caches hold ----

type security uint8

const (
	secUnchecked security = iota // not validated yet (or validation off)
	secSecure
	secInsecure
	secBogus
)

func (s security) String() string {
	return [...]string{"unchecked", "secure", "insecure", "bogus"}[s]
}

// cachedSet is an RRset learned from an authoritative answer.
type cachedSet struct {
	set   *rrset
	zone  string // the zone of the server it came from
	sec   security
	ede   uint16
	why   string
	orig  uint32   // TTL when stored
	proof []*rrset // NSEC/NSEC3 from the same answer (wildcard expansions)
	synth bool     // a CNAME made from a DNAME, never signed
}

// negEntry is a cached NXDOMAIN or NODATA with what proves it.
type negEntry struct {
	rcode int
	soa   *rrset
	proof []*rrset // NSEC, NSEC3 and their signatures
	zone  string
	sec   security
	ede   uint16
	why   string
	orig  uint32
	cut   bool // a proven DS NODATA at a delegation: an unsigned child zone
}

// keyEntry is what is known about a zone's keys.
type keyEntry struct {
	sec  security // secure: keys are validated; insecure: no DS (or unusable); bogus
	keys []*dnskey
	ede  uint16
	why  string
}

// delegation is a zone and its name servers.
type delegation struct {
	zone string
	ns   []nsHost
	// signed: the referral to it came with DS records, so its own answers
	// carry signatures (used to tell forged UDP answers, which have none)
	signed bool
	kept   time.Duration // how long it was to be kept when stored
}

type nsHost struct {
	name  string
	addrs []netip.Addr
}

// ---- servers ----

type server struct {
	srtt   time.Duration // smoothed round-trip time; 0 = unknown
	rttvar time.Duration // how much it varies (RFC 6298)
	// decayed: srtt was lowered while others were chosen (see decay); the
	// next answer measures it afresh
	decayed  bool
	fails    int       // consecutive timeouts
	until    time.Time // do not use before this (after failures)
	noEDNS   time.Time // answers only without EDNS until then
	lame     map[string]time.Time
	lastUsed time.Time
	// DNS Cookies (RFC 7873): the server cookie it gave, how many valid
	// cookies in a row, and until when not to send one (it chokes on the
	// option) or not to insist on one (it answers without one at times).
	ccookie    []byte // the client cookie for it, made once
	scookie    []byte
	cookieRun  int
	noCookie   time.Time
	looseUntil time.Time
	// plainUntil: its genuine (TCP) answers look like forged ones would
	// over UDP (no EDNS, no AA), so until then its UDP answers are not
	// doubted for that
	plainUntil time.Time
	// noTCPUntil: it answers over UDP but not over TCP (the connection is
	// refused or never answered), so until then a doubtful UDP answer from
	// it is the best that will come, and is used
	noTCPUntil time.Time
}

type infra struct {
	mu sync.Mutex
	m  map[netip.Addr]*server
}

func newInfra() *infra { return &infra{m: map[netip.Addr]*server{}} }

const unknownRTT = 250 * time.Millisecond

// maxServers bounds what is remembered about name servers: about 100
// bytes each.
const maxServers = 100000

func (in *infra) get(a netip.Addr) *server {
	s := in.m[a]
	if s == nil {
		if len(in.m) >= maxServers { // forget idle servers, then any
			for _, idle := range []time.Duration{time.Hour, infraForget, 0} {
				for k, v := range in.m {
					if time.Since(v.lastUsed) > idle {
						delete(in.m, k)
					}
				}
				if len(in.m) < maxServers*3/4 {
					break
				}
			}
		}
		s = &server{}
		in.m[a] = s
	}
	return s
}

// infraForget is how long what was learned about a server's speed and
// failures counts: a server that timed out once is slow on paper and would
// never be chosen again, so it would never get the chance to show it has
// recovered. After this long it is treated as unknown and tried afresh.
const infraForget = 15 * time.Minute

func (s *server) forgetOld(now time.Time) {
	if !s.lastUsed.IsZero() && now.Sub(s.lastUsed) > infraForget && now.After(s.until) {
		s.srtt, s.fails = 0, 0
	}
}

// score orders candidate servers: lower is better.
func (in *infra) score(a netip.Addr, zone string, now time.Time) time.Duration {
	in.mu.Lock()
	defer in.mu.Unlock()
	s := in.get(a)
	s.forgetOld(now)
	d := s.srtt
	if d == 0 {
		d = unknownRTT + time.Duration(rand.IntN(50))*time.Millisecond
	}
	if now.Before(s.until) {
		d += 10 * time.Second
	}
	if t, ok := s.lame[zone]; ok && now.Before(t) {
		d += time.Minute
	}
	return d
}

func (in *infra) timeout(a netip.Addr) time.Duration {
	in.mu.Lock()
	defer in.mu.Unlock()
	s := in.get(a)
	if s.srtt == 0 || s.decayed {
		// not measured, or not lately: the hedge, not the timeout, keeps
		// the wait short
		return 800 * time.Millisecond
	}
	return min(max(3*s.srtt, 150*time.Millisecond), 2*time.Second)
}

func (in *infra) ok(a netip.Addr, rtt time.Duration, now time.Time) {
	in.mu.Lock()
	defer in.mu.Unlock()
	s := in.get(a)
	if s.srtt == 0 || s.fails > 0 || s.decayed {
		s.srtt, s.rttvar, s.decayed = rtt, rtt/2, false
	} else {
		d := s.srtt - rtt
		if d < 0 {
			d = -d
		}
		s.rttvar = (3*s.rttvar + d) / 4
		s.srtt = (7*s.srtt + rtt) / 8
	}
	s.fails, s.until, s.lastUsed = 0, time.Time{}, now
}

// decay lowers, a little, the round trip of each of others slower than
// chosen, the server just chosen for a zone. A server once slow (a lost
// packet, a busy moment) would otherwise never be asked again while a
// sibling answers, though it may be the fastest; so after a few dozen
// choices of another (2% each) it is tried once, and its answer sets its
// round trip anew; so is a server never asked yet. Servers set aside
// after failures are left alone.
func (in *infra) decay(others []netip.Addr, chosen netip.Addr) {
	if len(others) == 0 {
		return
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	best := in.get(chosen).srtt
	if best == 0 {
		return
	}
	for _, a := range others {
		s := in.get(a)
		if s.fails > 0 {
			continue
		}
		if s.srtt == 0 {
			// never asked: it may be the fastest of all, so it is tried
			// in the same way, from the round trip assumed of it
			s.srtt, s.lastUsed = unknownRTT, time.Now()
		} else if s.srtt <= best {
			continue
		}
		s.srtt = s.srtt * 49 / 50 // once below best, it is chosen next
		s.decayed = true
	}
}

// rttStats returns a's smoothed round trip and how much it varies.
func (in *infra) rttStats(a netip.Addr) (srtt, rttvar time.Duration) {
	in.mu.Lock()
	defer in.mu.Unlock()
	s := in.get(a)
	return s.srtt, s.rttvar
}

// slow notes that a was still not answering after d, when another
// server's answer was used: its round trip is at least that. Not a
// failure: it is not set aside, only no longer preferred.
func (in *infra) slow(a netip.Addr, d time.Duration, now time.Time) {
	in.mu.Lock()
	defer in.mu.Unlock()
	s := in.get(a)
	// Weighted a quarter: once may be a lost packet, which says nothing
	// of how fast it is; a server slow again and again soon gives way
	// (and an unknown one takes the time at once).
	switch {
	case d <= s.srtt:
	case s.srtt == 0:
		s.srtt, s.rttvar = d, d/2
	default:
		s.rttvar = (3*s.rttvar + d - s.srtt) / 4
		s.srtt = (3*s.srtt + d) / 4
	}
	s.lastUsed = now
}

func (in *infra) fail(a netip.Addr, now time.Time) {
	in.mu.Lock()
	defer in.mu.Unlock()
	s := in.get(a)
	s.fails++
	s.srtt = min(max(s.srtt*2, time.Second), 5*time.Second)
	if s.fails >= 3 {
		s.until = now.Add(time.Duration(min(s.fails, 10)) * 10 * time.Second)
	}
	s.lastUsed = now
}

// backoff reports whether a has failed often enough in a row to be set
// aside for a while (fail): most likely down, not just losing a packet.
func (in *infra) backoff(a netip.Addr, now time.Time) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	return now.Before(in.get(a).until)
}

func (in *infra) setLame(a netip.Addr, zone string, now time.Time) {
	in.mu.Lock()
	defer in.mu.Unlock()
	s := in.get(a)
	if s.lame == nil {
		s.lame = map[string]time.Time{}
	}
	if len(s.lame) > 64 {
		clear(s.lame)
	}
	s.lame[zone] = now.Add(10 * time.Minute)
}

func (in *infra) setNoEDNS(a netip.Addr, now time.Time) {
	in.mu.Lock()
	in.get(a).noEDNS = now.Add(time.Hour)
	in.mu.Unlock()
}

func (in *infra) useEDNS(a netip.Addr, now time.Time) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	return !now.Before(in.get(a).noEDNS)
}

// cookieFor returns the client and server cookies to send to a, and
// whether a COOKIE option may be sent at all. make makes the client cookie
// the first time.
func (in *infra) cookieFor(a netip.Addr, now time.Time, make func(netip.Addr) []byte) (cc, sc []byte, ok bool) {
	in.mu.Lock()
	defer in.mu.Unlock()
	s := in.get(a)
	if s.ccookie == nil {
		s.ccookie = make(a)
	}
	return s.ccookie, s.scookie, !now.Before(s.noCookie)
}

// cookieGood records a valid server cookie from a.
func (in *infra) cookieGood(a netip.Addr, sc []byte) {
	in.mu.Lock()
	defer in.mu.Unlock()
	s := in.get(a)
	if len(sc) >= 8 && len(sc) <= 32 {
		s.scookie = append(s.scookie[:0], sc...)
	}
	s.cookieRun++
}

// cookieExpected reports whether a always sends cookies, so that a UDP
// answer without one is suspect: three valid ones in a row, and no
// genuine (TCP) answer without one lately.
func (in *infra) cookieExpected(a netip.Addr, now time.Time) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	s := in.get(a)
	return s.cookieRun >= cookieTrust && !now.Before(s.looseUntil)
}

// cookieLoose: a answered over TCP, genuinely, without a cookie (anycast
// instances that differ): stop insisting for a while.
func (in *infra) cookieLoose(a netip.Addr, now time.Time) {
	in.mu.Lock()
	defer in.mu.Unlock()
	s := in.get(a)
	s.cookieRun, s.looseUntil = 0, now.Add(time.Hour)
}

func (in *infra) setNoCookie(a netip.Addr, now time.Time) {
	in.mu.Lock()
	defer in.mu.Unlock()
	s := in.get(a)
	s.noCookie, s.cookieRun, s.scookie = now.Add(time.Hour), 0, nil
}

const cookieTrust = 3

// setPlain: a's genuine answers are unusual in a way that would make its
// UDP answers doubted (see Recursor.doubt); stop doubting them for a while.
func (in *infra) setPlain(a netip.Addr, now time.Time) {
	in.mu.Lock()
	in.get(a).plainUntil = now.Add(time.Hour)
	in.mu.Unlock()
}

func (in *infra) plain(a netip.Addr, now time.Time) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	return now.Before(in.get(a).plainUntil)
}

// setNoTCP: a answers over UDP, but its TCP connections are refused or
// never answered: stop asking it over TCP for a merely doubtful answer.
func (in *infra) setNoTCP(a netip.Addr, now time.Time) {
	in.mu.Lock()
	in.get(a).noTCPUntil = now.Add(time.Hour)
	in.mu.Unlock()
}

// rtt is a's smoothed round-trip time; 0 when unknown.
func (in *infra) rtt(a netip.Addr) time.Duration {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.get(a).srtt
}

func (in *infra) noTCP(a netip.Addr, now time.Time) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	return now.Before(in.get(a).noTCPUntil)
}

func (in *infra) size() int {
	in.mu.Lock()
	defer in.mu.Unlock()
	return len(in.m)
}

// ---- coalescing ----

// flights shares one lookup between concurrent callers. Waiters give up
// when their context ends, so lookups that wait on each other cannot hang.
// Nor do they wait that long: one whose waiting would close a circle, in
// which nobody could ever go on, is told at once (errLoop). Two zones whose
// name servers are in each other are asked about by two lookups, each of
// which then needs what the other is looking up.
type flights struct {
	mu sync.Mutex
	m  map[flightKey]*flight
	// who waits for what, by task (task.who): for another's lookup, or for
	// any one of its own helpers (lookupHosts, askEarly)
	waits   map[uint64]*flight
	helpers map[uint64][]uint64
}

var errFlightPanic = errors.New("lookup failed unexpectedly")

// flightKey: what is looked up, and since when. A lookup made after the
// caches were cleared joins none from before (task.epoch).
type flightKey struct {
	epoch uint64
	what  string
}

type flight struct {
	done   chan struct{}
	leader uint64 // the task making the lookup
	v      any
	err    error
}

func (f *flights) do(ctx context.Context, who, epoch uint64, what string, fn func() (any, error)) (any, error) {
	key := flightKey{epoch, what}
	f.mu.Lock()
	if f.m == nil {
		f.m, f.waits, f.helpers = map[flightKey]*flight{}, map[uint64]*flight{}, map[uint64][]uint64{}
	}
	if c, ok := f.m[key]; ok {
		if f.stuck(c.leader, map[uint64]bool{who: true}) {
			f.mu.Unlock()
			return nil, errLoop
		}
		f.waits[who] = c
		f.mu.Unlock()
		defer func() {
			f.mu.Lock()
			delete(f.waits, who)
			f.mu.Unlock()
		}()
		select {
		case <-c.done:
			return c.v, c.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	c := &flight{done: make(chan struct{}), leader: who, err: errFlightPanic} // replaced by fn's result unless it panics
	f.m[key] = c
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		delete(f.m, key)
		f.mu.Unlock()
		close(c.done)
	}()
	c.v, c.err = fn()
	return c.v, c.err
}

// stuck reports whether task n can only go on once one of those in circle
// does: it waits for one of them, or for others that do, or every one of
// its helpers does. (f.mu is held.)
func (f *flights) stuck(n uint64, circle map[uint64]bool) bool {
	if circle[n] {
		return true
	}
	circle[n] = true
	if c := f.waits[n]; c != nil {
		return f.stuck(c.leader, circle)
	}
	hs := f.helpers[n]
	for _, h := range hs {
		if !f.stuck(h, circle) {
			return false
		}
	}
	return len(hs) > 0
}

// waitHelpers notes which of its helpers who waits for (none: it goes on),
// and reports whether one of them can still get anywhere.
func (f *flights) waitHelpers(who uint64, hs []uint64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.helpers == nil {
		f.m, f.waits, f.helpers = map[flightKey]*flight{}, map[uint64]*flight{}, map[uint64][]uint64{}
	}
	if len(hs) == 0 {
		delete(f.helpers, who)
		return false
	}
	f.helpers[who] = hs
	return slices.ContainsFunc(hs, func(h uint64) bool { return !f.stuck(h, map[uint64]bool{who: true}) })
}
