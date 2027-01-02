// Package resolver answers queries from local zones, the cache or the
// upstream group, and prepares each answer for the client that asked.
package resolver

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/harryheros/dnsnova/internal/cookie"
	m "github.com/harryheros/dnsnova/internal/dnsmsg"
	"github.com/harryheros/dnsnova/internal/filter"
	"github.com/harryheros/dnsnova/internal/locality"
	"github.com/harryheros/dnsnova/internal/stats"
)

// StaleTTL is the TTL given to clients for answers served past their
// expiration while a fresh one is fetched (RFC 8767).
const StaleTTL = 30

// An answer that expired no more than staleAtOnce ago is given at once,
// while a fresh one is fetched: it is most likely still right, and asked
// for regularly. An older one may well be wrong (a site that moved
// overnight), so the fresh one is waited for, as RFC 8767 section 5
// recommends, for staleWait at most: then, or when it cannot be had, the
// old one is given after all.
const (
	staleAtOnce = time.Hour
	staleWait   = 1800 * time.Millisecond
	staleRetry  = 30 * time.Second // after none was to be had, nobody waits again for this long
)

// Exchanger is the upstream group.
type Exchanger interface {
	Exchange(ctx context.Context, msg []byte) ([]byte, error)
}

// Settings can be replaced at run time with Apply.
type Settings struct {
	CacheSize           int
	MinTTL              uint32
	MaxTTL              uint32
	MaxNegTTL           uint32
	ServeStale          time.Duration
	Prefetch            bool
	BlockANY            bool
	UDPMaxSize          int
	Timeout             time.Duration
	UpstreamConcurrency int      // 0 = unlimited
	ZoneConcurrency     int      // 0 = unlimited
	DDR                 [][]byte // SVCB record data for _dns.resolver.arpa
	// CheckZone (wire format, lowercase) is the zone of "check it yourself"
	// names, such as check.dns.example.com: a query for <token>.<zone> is
	// answered locally (NXDOMAIN, not cached) with Status "probe", so the
	// server can tell the status page that it was asked. Empty: off.
	CheckZone string
	// Local answers names from local.records (see NewLocalNames).
	Local *LocalNames
	// LocalDomains are wire-format domains answered NXDOMAIN locally when
	// not in Local or Forward (local.domains).
	LocalDomains map[string]bool
	// BlockSingleLabel answers single-label names NXDOMAIN locally when not
	// in Local or Forward (local.block_single_label).
	BlockSingleLabel bool
	// Source says who answers and how answers are checked: the upstreams, or
	// the recursion with what it trusts. Changing it clears the cache, whose
	// answers another source gave.
	Source string
	// ECS is an EDNS Client Subnet option (dnsmsg.ClientSubnet) added to
	// every upstream query: one fixed network, the same for all clients,
	// so the cache holds one view. Changing it clears the cache.
	ECS []byte
	// ClientSubnets, instead, sends each client's own network (see
	// subnet.go), and keeps answers by the network they are for. Nil:
	// off. Changing it clears the cache.
	ClientSubnets *SubnetPolicy
	// Rebinding refuses public names that point into private networks;
	// nil: off.
	Rebinding *Rebinding
	// Forward sends names under some domains to servers of their own
	// (local.forward), never to the upstreams. Nil: none.
	Forward *Forwards
	// ServerID names this server to clients that ask which one answered:
	// NSID (RFC 5001) and CH TXT id.server, for telling the nodes behind
	// one anycast address apart. Empty: not said.
	ServerID string
	// Groups sorts clients into groups with their own filtering. Nil: none.
	Groups *Groups
	// Locality picks which view's answer a client gets, for names whose
	// answers depend on where they are asked from (private locality, see
	// package locality). Nil: off.
	Locality *locality.Mapper

	// Set by Apply. ups: who is asked; gen: which contents of the cache
	// lookups under these settings may add to (see cache.gen); minGen:
	// the oldest generation of cached entries these settings may read;
	// viewsMinGen: oldest generation for locality view entries.
	ups         Exchanger
	gen         uint64
	minGen      uint64
	viewsMinGen uint64
}

var (
	errUpstreamBusy = errors.New("too many upstream queries in flight")
	errZoneBusy     = errors.New("too many upstream queries for one domain")
)

// Resolver is safe for concurrent use.
type Resolver struct {
	// set is read once per query, which keeps to what it read until it is
	// answered: the settings, who is asked, and which contents of the cache
	// the answer belongs in never come from two configurations.
	set     atomic.Pointer[Settings]
	setMu   sync.Mutex // one change at a time (Apply, ClearCache)
	local   atomic.Pointer[LocalNames]
	filter  atomic.Pointer[filter.Set]
	cookies atomic.Pointer[cookie.Jar]
	sem     globalLimiter
	cache   *cache
	sf      flightGroup
	zones   zoneLimiter
	stats   *stats.Stats
	now     func() time.Time
}

// New returns a resolver.
func New(s Settings, ups Exchanger, st *stats.Stats) *Resolver {
	r := &Resolver{cache: newCache(s.CacheSize), stats: st, now: time.Now}
	r.Apply(s, ups)
	return r
}

// Apply switches to new settings, and to asking x, in one step. Cached
// answers are kept if these settings could have given them: those from
// another source, for another network or for the views of other exits go,
// and so do those kept for longer than cache.min_ttl, max_ttl and
// max_negative_ttl now allow.
//
// Lookups under way are not waited for: their clients are answered, and
// nothing they find is kept if anything had to go (cache.gen).
func (r *Resolver) Apply(s Settings, x Exchanger) {
	r.setMu.Lock()
	defer r.setMu.Unlock()
	old := r.set.Load()
	s.ups, s.gen, s.minGen, s.viewsMinGen = x, 0, 0, 0
	var drop func(*entry) bool
	fullDrop, viewsDrop, limitsDrop := false, false, false
	if old != nil {
		s.gen, s.minGen, s.viewsMinGen = old.gen, old.minGen, old.viewsMinGen
		views := old.Locality.Signature() != s.Locality.Signature()
		limits := old.MinTTL != s.MinTTL || old.MaxTTL != s.MaxTTL || old.MaxNegTTL != s.MaxNegTTL
		switch {
		case old.Source != s.Source || !bytes.Equal(old.ECS, s.ECS) || old.Forward.spec() != s.Forward.spec() || !samePolicy(old.ClientSubnets, s.ClientSubnets):
			fullDrop = true
		case views || limits:
			viewsDrop, limitsDrop = views, limits
		}
	}
	if fullDrop || viewsDrop || limitsDrop {
		s.gen++
		newGen := s.gen
		if fullDrop {
			s.minGen = newGen
			s.viewsMinGen = newGen
			drop = func(e *entry) bool { return e.gen < newGen }
		} else {
			if viewsDrop {
				s.viewsMinGen = newGen
			}
			drop = func(e *entry) bool {
				return e.gen < newGen && (viewsDrop && e.views != nil || limitsDrop && e.outlives(&s))
			}
		}
		r.cache.gen.Store(s.gen) // from here on, no lookup under the old settings adds anything
	}
	r.set.Store(&s)
	if drop != nil {
		r.cache.drop(drop)
	}
	r.cache.setSize(s.CacheSize)
	r.local.Store(s.Local)
	if old == nil || old.UpstreamConcurrency != s.UpstreamConcurrency {
		r.sem.setLimit(s.UpstreamConcurrency)
	}
}

func samePolicy(a, b *SubnetPolicy) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

// SetLocalNames atomically replaces local DNS records (including watched
// hosts files) without touching the cache or other resolver settings.
func (r *Resolver) SetLocalNames(l *LocalNames) { r.local.Store(l) }

// SetFilter replaces the block rules of the filtered service (nil: none).
func (r *Resolver) SetFilter(f *filter.Set) { r.filter.Store(f) }

// SetCookies turns DNS Cookies (RFC 7873) on with jar, or off (nil): a
// query's COOKIE option is then ignored, as by a server without them.
func (r *Resolver) SetCookies(jar *cookie.Jar) { r.cookies.Store(jar) }

// ClearCache drops every cached answer, and those of lookups under way.
func (r *Resolver) ClearCache() {
	r.setMu.Lock()
	defer r.setMu.Unlock()
	s := *r.set.Load()
	s.gen++
	clearGen := s.gen
	s.minGen = clearGen
	s.viewsMinGen = clearGen
	r.cache.gen.Store(clearGen)
	r.set.Store(&s)
	r.cache.drop(func(e *entry) bool { return e.gen < clearGen })
}

// CacheCounts returns the number of positive and negative cache entries.
func (r *Resolver) CacheCounts() (positive, negative int) { return r.cache.counts() }

// Opts describe how a query arrived.
type Opts struct {
	UDP       bool // apply the client's UDP size limit
	Encrypted bool // DoT, DoH or DoQ: pad responses for clients that pad (RFC 8467)
	Filter    bool // the query came in through the filtered service
	// Client is the address the query came from, for its DNS Cookie.
	Client netip.Addr
}

// BlockedTTL is how long clients may remember that a name is blocked: short,
// so an allow rule takes effect soon.
const BlockedTTL = 60

// Result is the outcome of Resolve.
type Result struct {
	Resp   []byte   // nil: drop the packet
	Q      *m.Query // nil if the packet could not be parsed
	Source int      // stats.Source*
	Status string   // for logs: hit, stale, miss, local, refused, ...
	// Filtered: answered by the filtered service (whether or not blocked).
	Filtered bool
	// Cookie is what the query's DNS Cookie showed (cookie.None when
	// cookies are off). Good: the client is not spoofed.
	Cookie cookie.State
	// CookieOpt is the COOKIE option sent with Resp, for a response made
	// again later (a truncated one, BADCOOKIE).
	CookieOpt []byte
	// Group is the client's group (clients.groups), or "".
	Group string
	// BlockedByGroup: blocked by a rule of the client's group, not by the
	// block lists.
	BlockedByGroup bool
	// BlockedByCNAME: blocked because a CNAME target matched a filter rule
	// (CNAME cloaking).
	BlockedByCNAME bool
	// Rebinding: an answer refused because it pointed into a private
	// network (DNS rebinding protection)
	Rebinding bool
}

// Resolve answers one raw query. udp applies the client's UDP size limit.
func (r *Resolver) Resolve(req []byte, udp bool) Result {
	return r.ResolveOpts(req, Opts{UDP: udp})
}

// ResolveOpts answers one raw query that arrived as o describes.
func (r *Resolver) ResolveOpts(req []byte, o Opts) Result {
	res, _ := r.resolve(req, o, true)
	return res
}

// ResolveCached answers a query only if no upstream needs to be asked:
// from the cache, a local name or an error. It reports false when the query
// needs an upstream; nothing has been counted then, and the caller should
// call ResolveOpts (typically on another goroutine). A busy UDP listener
// answers most queries this way without starting a goroutine for each.
func (r *Resolver) ResolveCached(req []byte, o Opts) (Result, bool) {
	return r.resolve(req, o, false)
}

func (r *Resolver) resolve(req []byte, o Opts, mayFetch bool) (Result, bool) {
	start := r.now()
	s := r.set.Load()
	q, rc, err := m.ParseQuery(req)
	if err != nil {
		r.stats.Rejected[stats.RejectMalformed].Add(1)
		return Result{Status: "malformed"}, true
	}
	g := s.Groups.find(o.Client)
	f := finisher{r: r, req: req, q: q, o: o, s: s, g: g, filt: g.filtering(o.Filter)}
	if rc != 0 {
		return f.done(Result{Resp: m.ErrorResponse(req, q, rc), Q: q, Source: stats.SourceLocal, Status: strings.ToLower(m.RcodeString(rc))}, nil), true
	}
	if s.ServerID != "" && q.Class == classCH && q.Type == typeTXT && (q.Name == wireIDServer || q.Name == wireHostnameBind) {
		return f.done(Result{Resp: m.Answer(req, q, 0, txt(s.ServerID)), Q: q, Source: stats.SourceLocal, Status: "local"}, nil), true
	}
	if s.Locality != nil && q.Class == classCH && q.Type == typeTXT && q.Name == wireLocality {
		// which view this client gets, and why: for the client alone
		v, by := s.Locality.Explain(o.Client)
		if by == "" {
			by = "none"
		}
		return f.done(Result{Resp: m.AnswerMulti(req, q, 0, [][]byte{txt("view=" + s.Locality.ViewName(v)), txt("by=" + by)}),
			Q: q, Source: stats.SourceLocal, Status: "local"}, nil), true
	}
	switch {
	case q.Class != m.ClassIN, q.Type == m.TypeAXFR, q.Type == m.TypeIXFR:
		return f.done(Result{Resp: m.ErrorResponse(req, q, m.RcodeRefused), Q: q, Source: stats.SourceLocal, Status: "refused"},
			m.EDE(m.EDENotSupported, "zone transfers and non-IN classes are not served")), true
	case q.Type == m.TypeANY && s.BlockANY:
		return f.done(Result{Resp: m.ErrorResponse(req, q, m.RcodeNotImp), Q: q, Source: stats.SourceLocal, Status: "notimp"},
			m.EDE(m.EDENotSupported, "ANY queries are not answered (RFC 8482)")), true
	}
	if s.CheckZone != "" && isProbe(q.Name, s.CheckZone) {
		return f.done(Result{Resp: m.NegativeSOA(req, q, s.CheckZone, 0, m.RcodeNXDomain), Q: q, Source: stats.SourceLocal, Status: "probe"}, nil), true
	}
	if loc := r.local.Load(); loc != nil {
		if resp := loc.answer(req, q); resp != nil {
			// Do not send a hidden name upstream or put it in the shared cache.
			if g != nil && g.NoLocal {
				resp = m.ErrorResponse(req, q, m.RcodeNXDomain)
			}
			return f.done(Result{Resp: resp, Q: q, Source: stats.SourceLocal, Status: "local"}, nil), true
		}
	}
	// A forwarded domain is the administrator's own: its servers answer,
	// also for private reverse zones otherwise answered here.
	forwarded := s.Forward.match(q.Name) != nil
	if resp := localAnswer(req, q, s); resp != nil && !forwarded {
		return f.done(Result{Resp: resp, Q: q, Source: stats.SourceLocal, Status: "local"}, nil), true
	}
	if q.Flags&m.FlagRD == 0 {
		// A resolver's clients ask for recursion. Without it the only
		// thing to learn here is what others have looked up (the cache),
		// so nothing is answered from it and nobody is asked.
		return f.done(Result{Resp: m.ErrorResponse(req, q, m.RcodeRefused), Q: q, Source: stats.SourceLocal, Status: "refused"},
			m.EDE(m.EDENotAuth, "recursion not requested")), true
	}
	if blocked, byGroup := f.nameBlocked(q.Name); blocked {
		return f.blocked(byGroup, false), true
	}

	key := q.CacheKey()
	now := r.now()
	// each client's own network (EDNS Client Subnet): the answer for it
	if s.ClientSubnets != nil {
		cn, err := s.ClientSubnets.network(req, o.Client)
		if err != nil {
			return f.done(Result{Resp: m.ErrorResponse(req, q, m.RcodeFormErr), Q: q, Source: stats.SourceLocal, Status: "formerr"},
				m.EDE(m.EDEOther, "malformed client subnet option")), true
		}
		f.cn = &cn
	}
	e, ekey := r.cache.lookup(key, f.cn, now, s)
	if e != nil {
		e.touch()
	}
	// private locality: an answer that depends on where it is asked from
	// has one variant per view, and the client gets its own
	view, cc := 0, ""
	if s.Locality != nil {
		view, _, cc = s.Locality.Place(o.Client)
	}
	ev := e.variant(view) // nil: none for this view yet (asked below)
	if ev != nil && now.Before(e.expire) {
		if s.Prefetch && e.ttl >= 10 && e.expire.Sub(now) < time.Duration(e.ttl)*time.Second/10 {
			r.refreshAsync(s, ekey, q, e, now, view, f.cn)
		}
		f.scope = ev.scope
		if blocked, byGroup := f.cnameBlocked(ev); blocked {
			return f.blocked(byGroup, true), true
		}
		if f.rebound(ev) {
			return f.rebinding(), true
		}
		res := Result{Resp: r.build(ev, req, q, now, false, s), Q: q, Source: stats.SourceCache, Status: "hit"}
		if ev.failure {
			res.Status = "servfail"
		}
		f.report(e, cc)
		r.stats.LatencyCache.Observe(r.now().Sub(start))
		return f.done(res, ev.ede), true
	}
	stale := ev != nil && !e.failure && s.ServeStale > 0 && now.Before(e.expire.Add(s.ServeStale))
	giveStale := func(took *stats.Histogram) Result {
		f.scope = ev.scope
		if blocked, byGroup := f.cnameBlocked(ev); blocked {
			return f.blocked(byGroup, true)
		}
		if f.rebound(ev) {
			return f.rebinding()
		}
		res := Result{Resp: r.build(ev, req, q, now, true, s), Q: q, Source: stats.SourceStale, Status: "stale"}
		f.report(e, cc)
		took.Observe(r.now().Sub(start))
		return f.done(res, append(slices.Clip(ev.ede), m.EDE(m.EDEStaleAnswer, "")...))
	}
	if stale && (now.Sub(e.expire) <= staleAtOnce || now.UnixNano() < e.nextRefresh.Load()) {
		r.refreshAsync(s, ekey, q, e, now, view, f.cn)
		return giveStale(r.stats.LatencyCache), true
	}

	if !mayFetch {
		return Result{}, false
	}
	var fresh *entry
	if !stale {
		fresh, err = r.sf.do(flightKey(key, s, view, f.cn), func() (*entry, error) { return r.fetch(s, q, view, f.cn) })
	} else if fresh, err = r.fetchWithin(staleWait, flightKey(key, s, view, f.cn), s, q, view, f.cn); err != nil || fresh.failure {
		e.nextRefresh.Store(now.Add(staleRetry).UnixNano())
		return giveStale(r.stats.LatencyUpstream), true
	}
	if err != nil {
		switch {
		case errors.Is(err, errUpstreamBusy):
			r.stats.Rejected[stats.RejectUpstreamBusy].Add(1)
		case errors.Is(err, errZoneBusy):
			r.stats.Rejected[stats.RejectZoneBusy].Add(1)
		}
		return f.done(Result{Resp: m.ErrorResponse(req, q, m.RcodeServFail), Q: q, Source: stats.SourceUpstream, Status: "servfail"},
			m.EDE(m.EDEOther, "server busy")), true
	}
	top := fresh
	if fresh = top.variant(view); fresh == nil {
		fresh = top // (the recursion always answers for the view asked)
	}
	if blocked, byGroup := f.cnameBlocked(fresh); blocked {
		return f.blocked(byGroup, true), true
	}
	if f.rebound(fresh) {
		return f.rebinding(), true
	}
	f.scope = fresh.scope
	res := Result{Resp: r.build(fresh, req, q, r.now(), false, s), Q: q, Source: stats.SourceUpstream, Status: "miss"}
	if fresh.failure {
		res.Status = "servfail"
	}
	f.report(top, cc)
	r.stats.LatencyUpstream.Observe(r.now().Sub(start))
	return f.done(res, fresh.ede), true
}

var errLate = errors.New("no fresh answer in time")

// fetchWithin is fetch (or joins the one under key), waited for no longer
// than d. One that takes longer goes on, and what it finds is cached.
func (r *Resolver) fetchWithin(d time.Duration, key flight, s *Settings, q *m.Query, view int, cn *clientNet) (*entry, error) {
	type result struct {
		e   *entry
		err error
	}
	ch := make(chan result, 1)
	go func() {
		e, err := r.sf.do(key, func() (*entry, error) { return r.fetch(s, q, view, cn) })
		ch <- result{e, err}
	}()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case x := <-ch:
		return x.e, x.err
	case <-t.C:
		return nil, errLate
	}
}

// report counts the query for the siting report (private locality): the
// client's country, and whether the answer depends on where it is asked
// from. Counts only.
// cc is the client's country as Place found it: "" when a network chose
// its view first, then looked up here (once per such query).
func (f *finisher) report(e *entry, cc string) {
	if l := f.s.Locality; l != nil {
		if cc == "" {
			cc = l.Country(f.o.Client)
		}
		l.Report.Add(cc, e.views != nil)
	}
}

// flightKey: lookups for clients of different views do not share one
// flight, since each needs its own view's answer (the recursion shares
// the questions sent); nor do those for clients of different networks, nor
// those from before and after a change that dropped answers.
func flightKey(key string, s *Settings, view int, cn *clientNet) flight {
	if cn != nil {
		key += cn.flight()
	}
	if s.Locality != nil {
		key += string([]byte{0xff, byte(view)})
	}
	return flight{s.gen, key}
}

// finisher prepares every response the same way, whatever produced it.
type finisher struct {
	// cn: the client's network (Settings.ClientSubnets; nil: off); scope:
	// how far the answer holds, for the response's client subnet option
	cn    *clientNet
	scope int
	r     *Resolver
	req   []byte
	q     *m.Query
	o     Opts
	s     *Settings
	g     *Group // the client's group, or nil
	filt  bool   // the block lists apply
}

// nameBlocked reports whether name is blocked for this client, and whether
// by its group's own rules rather than the block lists (when they apply).
// A group's allow rule wins over both.
func (f finisher) nameBlocked(name string) (blocked, byGroup bool) {
	if gr := f.g.rules(); gr != nil {
		if gr.Allowed(name) {
			return false, false
		}
		if gr.Blocked(name) {
			return true, true
		}
	}
	return f.filt && f.r.filter.Load().Blocked(name), false
}

// blocked answers a name the filtered service blocks: NXDOMAIN with an SOA
// so clients remember it briefly, and an Extended DNS Error so people and
// programs can tell it was blocked.
func (f finisher) blocked(byGroup, byCNAME bool) Result {
	res := Result{Resp: m.NegativeSOA(f.req, f.q, f.q.Name, BlockedTTL, m.RcodeNXDomain), Q: f.q, Source: stats.SourceBlocked, Status: "blocked", BlockedByCNAME: byCNAME}
	why := "blocked by this server's filter"
	if byGroup {
		res.BlockedByGroup = true
		why = "blocked by a rule of this client's group"
	}
	return f.done(res, m.EDE(m.EDEBlocked, why))
}

// cnameBlocked reports whether the filtered service must block an answer
// because its CNAME chain leads to a blocked name: trackers disguised as a
// site's own subdomain ("CNAME cloaking"). A name the operator allowed
// explicitly is never blocked this way.
func (f finisher) cnameBlocked(e *entry) (blocked, byGroup bool) {
	gr := f.g.rules()
	if (!f.filt && gr == nil) || (len(e.cnames) == 0 && !e.cnamesCut) {
		return false, false
	}
	if gr != nil && gr.Allowed(f.q.Name) {
		return false, false
	}
	set := f.r.filter.Load()
	if !f.filt {
		set = nil
	}
	if set != nil && set.Allowed(f.q.Name) {
		set = nil // the lists exempt the name; the group's rules still apply
	}
	if set == nil && gr == nil {
		return false, false
	}
	if e.cnamesCut {
		return true, set == nil // too long to check every name: fail closed
	}
	for _, c := range e.cnames {
		if gr != nil && gr.Blocked(c) {
			return true, true
		}
		if set != nil && set.Blocked(c) {
			return true, false
		}
	}
	return false, false
}

// done adds Extended DNS Errors (for clients that use EDNS), keeps UDP
// answers within the client's size limit, pads encrypted answers for
// clients that pad, and counts the result.
func (f finisher) done(res Result, ede []byte) Result {
	res.Filtered, res.Group = f.filt, f.g.name()
	if f.q != nil && f.q.EDNS && f.q.Cookie != nil {
		if jar := f.r.cookies.Load(); jar != nil {
			res.Cookie = cookie.Check(f.q.Cookie)
			if res.Cookie == cookie.Bad && jar.Verify(f.q.Cookie, f.o.Client) {
				res.Cookie = cookie.Good
			}
			f.r.stats.Cookies[res.Cookie-cookie.ClientOnly].Add(1)
			res.CookieOpt = jar.Answer(f.q.Cookie, f.o.Client)
		}
	}
	if res.Resp != nil && f.q != nil && f.q.EDNS {
		opts := append(slices.Clip(ede), res.CookieOpt...)
		opts = append(opts, f.cn.answer(f.scope)...)
		if f.q.NSID && f.s.ServerID != "" {
			opts = append(opts, m.NSID(f.s.ServerID)...)
		}
		res.Resp = m.AddOptions(res.Resp, opts)
	}
	if res.Resp != nil && f.q != nil {
		full := res.Resp
		res.Resp = f.r.fit(res.Resp, f.req, f.q, f.o.UDP, f.s)
		if len(res.Resp) != len(full) { // truncated: the cookie still goes along
			res.Resp = m.AddOptions(res.Resp, res.CookieOpt)
		}
		if f.o.Encrypted && f.q.Padding {
			res.Resp = m.Pad(res.Resp, m.PaddingBlock)
		}
	}
	f.r.stats.Sources[res.Source].Add(1)
	f.r.stats.Rcode(m.Rcode(res.Resp))
	return res
}

// refreshAsync fetches a fresh copy in the background, at most once per 5s
// per entry; concurrent refreshes of a key share one upstream query.
func (r *Resolver) refreshAsync(s *Settings, key string, q *m.Query, e *entry, now time.Time, view int, cn *clientNet) {
	next := e.nextRefresh.Load()
	if now.UnixNano() < next || !e.nextRefresh.CompareAndSwap(next, now.Add(5*time.Second).UnixNano()) {
		return
	}
	r.stats.Refreshes.Add(1)
	go r.sf.do(flightKey(key, s, view, cn), func() (*entry, error) { return r.fetch(s, q, view, cn) })
}

// fetch asks the upstreams (or the recursion) for q under the settings the
// query came in with, for a client in view (private locality; 0 when off)
// and of network cn (each client's own network sent; nil when off).
func (r *Resolver) fetch(s *Settings, q *m.Query, view int, cn *clientNet) (*entry, error) {
	releaseGlobal, ok := r.sem.acquire()
	if !ok {
		return nil, errUpstreamBusy
	}
	defer releaseGlobal()
	zone := zoneOf(q.Name)
	release, ok := r.zones.acquire(zone, s.ZoneConcurrency)
	if !ok {
		return nil, errZoneBusy
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), s.Timeout)
	defer cancel()
	var e *entry
	x, ecs := s.ups, s.ECS
	if cn != nil {
		ecs = cn.option()
	}
	fwd := s.Forward.match(q.Name)
	if fwd != nil {
		x, ecs = fwd, nil // a private server: no client subnet
	}
	var vars *locality.Variants
	if s.Locality != nil && fwd == nil {
		// (the view, with the exits it is a view of: the recursion answers
		// for it only if its exits are these)
		vars = &locality.Variants{View: view, Layout: s.Locality.Signature()}
		ctx = locality.WithVariants(ctx, vars)
	}
	resp, err := x.Exchange(ctx, m.BuildUpstreamQuery(q, ecs))
	if err == nil && fwd != nil && len(resp) >= m.HeaderLen {
		// Not validated here, and a router's AD bit says nothing: no AD.
		binary.BigEndian.PutUint16(resp[2:], m.U16(resp, 2)&^m.FlagAD)
	}
	scope := 0
	if err == nil && ecs != nil && cn != nil {
		scope = scopeOf(resp, cn.p)
	}
	if err == nil {
		e, err = analyze(resp, q)
	}
	if err != nil {
		// Nobody answered usefully: remember the failure briefly (RFC 9520).
		if e = failureEntry(q, err); e == nil {
			return nil, err
		}
	}
	e.stored = r.now()
	if e.cacheable {
		e.limit(s)
	}
	e.expire = e.stored.Add(time.Duration(e.ttl) * time.Second)
	switch {
	case vars != nil && vars.Discarded():
		e.cacheable = false // the client's own answer, for views of other exits
	case vars != nil && err == nil && !e.failure:
		e.addVariants(vars.Get(), q, view, s)
	}
	key := q.CacheKey()
	if e.failure && s.ServeStale > 0 {
		// An answer that can still be served stale is better than SERVFAIL.
		// With each client's own network, the answer the client is served
		// may be kept for a wider network than the failure would be.
		var old *entry
		if cn != nil && fwd == nil {
			old, _ = r.cache.lookup(key, cn, e.stored, s)
		} else {
			old, _ = r.cache.lookup(key, nil, e.stored, s)
		}
		if old != nil && !old.failure && e.stored.Before(old.expire.Add(s.ServeStale)) {
			e.cacheable = false
		}
	}
	if cn != nil && fwd == nil {
		if e.failure && ecs != nil {
			scope = cn.p.Bits() // nothing says how far a failure holds: this network's alone
		}
		e.scope = scope
		if e.cacheable {
			key = r.cache.slotFor(key, cn, scope, e.expire, s.gen)
		}
	}
	if e.cacheable {
		r.cache.set(key, e, s.gen)
	}
	return e, nil
}

// limit sets how long e may be cached: as long as its records say, within
// the limits of s. With 0 it is not cached.
func (e *entry) limit(s *Settings) {
	e.raw = e.ttl
	e.ttl = e.within(s)
	e.cacheable = e.ttl > 0
}

// within is how long s lets e be cached. min_ttl does not stretch answers
// with DNSSEC signatures, whose TTLs say how long those are of use.
func (e *entry) within(s *Settings) uint32 {
	switch {
	case e.failure:
		return e.raw // FailTTL: short by design, not subject to min_ttl
	case e.negative:
		return min(e.raw, s.MaxNegTTL)
	case e.signed:
		return min(e.raw, s.MaxTTL)
	}
	return min(max(e.raw, s.MinTTL), s.MaxTTL)
}

// outlives reports whether e, cached under other limits, is kept for
// longer than s lets it be.
func (e *entry) outlives(s *Settings) bool {
	if e.scopes != nil {
		return false // an index, not an answer
	}
	return e.within(s) < e.ttl || slices.ContainsFunc(e.views, func(v *entry) bool { return v != nil && v != e && v.outlives(s) })
}

// build turns a cached entry into the response for one particular query.
func (r *Resolver) build(e *entry, req []byte, q *m.Query, now time.Time, stale bool, s *Settings) []byte {
	out := make([]byte, len(e.msg), len(e.msg)+11)
	copy(out, e.msg)

	// The client's ID and its exact question bytes (keeps 0x20 case mixing).
	binary.BigEndian.PutUint16(out, q.ID)
	if e.qEnd == q.QEnd {
		copy(out[m.HeaderLen:e.qEnd], req[m.HeaderLen:q.QEnd])
	}

	flags := m.U16(out, 2)
	upAD := flags & m.FlagAD
	flags &^= m.FlagAA | m.FlagRD | m.FlagCD | m.FlagAD
	flags |= m.FlagRA | q.Flags&(m.FlagRD|m.FlagCD)
	if (q.DO || q.Flags&m.FlagAD != 0) && q.Flags&m.FlagCD == 0 && !stale {
		// RFC 6840 5.8: AD only for clients that asked. Not with CD (the
		// client checks for itself), and not on a stale answer, whose
		// signatures may have expired since it was validated.
		flags |= upAD
	}
	binary.BigEndian.PutUint16(out[2:], flags)

	var age uint32
	if d := now.Sub(e.stored); d > 0 {
		age = uint32(d / time.Second)
	}
	for i, off := range e.ttlOffs {
		var t uint32
		if stale {
			t = StaleTTL
		} else {
			t = e.ttls[i]
			if e.cacheable {
				if !e.negative && !e.signed {
					t = max(t, s.MinTTL)
				}
				t = min(t, e.ttl)
			}
			if t > age {
				t -= age
			} else {
				t = 0
			}
		}
		binary.BigEndian.PutUint32(out[off:], t)
	}

	if q.EDNS { // the client's own OPT record; the upstream's was removed
		out = m.AppendOPT(out, uint16(s.UDPMaxSize), q.DO, nil)
		binary.BigEndian.PutUint16(out[10:], m.U16(out, 10)+1)
	}
	return out
}

// fit truncates a UDP response that exceeds the client's limit.
func (r *Resolver) fit(out, req []byte, q *m.Query, udp bool, s *Settings) []byte {
	if !udp {
		return out
	}
	limit := 512
	if q.EDNS {
		limit = min(max(int(q.UDPSize), 512), s.UDPMaxSize)
	}
	if len(out) <= limit {
		return out
	}
	r.stats.Truncated.Add(1)
	return m.Truncated(req, q, m.Rcode(out))
}

// Janitor removes expired entries once a minute until ctx is done.
func (r *Resolver) Janitor(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.cache.sweep(r.now(), r.set.Load().ServeStale)
		}
	}
}

// ---- per-domain upstream concurrency ----

// globalLimiter bounds total upstream fetches across concurrency limit
// reloads without overlapping old and new slot pools.
type globalLimiter struct {
	mu       sync.Mutex
	inFlight int
	limit    int
}

func (g *globalLimiter) setLimit(limit int) {
	g.mu.Lock()
	g.limit = limit
	g.mu.Unlock()
}

func (g *globalLimiter) acquire() (func(), bool) {
	g.mu.Lock()
	if g.limit <= 0 {
		g.mu.Unlock()
		return func() {}, true
	}
	if g.inFlight >= g.limit {
		g.mu.Unlock()
		return nil, false
	}
	g.inFlight++
	g.mu.Unlock()
	return func() {
		g.mu.Lock()
		if g.inFlight > 0 {
			g.inFlight--
		}
		g.mu.Unlock()
	}, true
}

// zoneLimiter caps concurrent upstream queries per parent domain, so a flood
// of random subdomains of one domain cannot occupy every upstream slot.
type zoneLimiter struct {
	mu sync.Mutex
	n  map[string]int
}

func (z *zoneLimiter) acquire(zone string, limit int) (func(), bool) {
	if limit <= 0 {
		return func() {}, true
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.n == nil {
		z.n = map[string]int{}
	}
	if z.n[zone] >= limit {
		return nil, false
	}
	z.n[zone]++
	return func() { z.release(zone) }, true
}

func (z *zoneLimiter) release(zone string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.n[zone] <= 1 {
		delete(z.n, zone)
	} else {
		z.n[zone]--
	}
}

// zoneOf approximates the registered domain of a wire-format name: the last
// two labels, or three when the second-level label looks like a public
// suffix such as co.uk or com.au, or four under arpa. It only groups queries for the limiter, so
// an occasional wrong guess just means a slightly wider or narrower group.
func zoneOf(name string) string {
	var starts []int
	for i := 0; i < len(name); i += 1 + int(name[i]) {
		starts = append(starts, i)
	}
	n := len(starts)
	if n <= 2 {
		return name
	}
	keep := 2
	tld := name[starts[n-1]+1:]
	sld := name[starts[n-2]+1 : starts[n-1]]
	switch {
	case tld == "arpa":
		keep = 4 // reverse lookups: group by /16 (IPv4) or 8 nibbles (IPv6)
	case len(tld) == 2 && len(sld) <= 3:
		keep = 3
	}
	if keep >= n {
		return name
	}
	return name[starts[n-keep]:]
}
