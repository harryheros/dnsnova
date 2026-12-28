package recursor

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
	"github.com/harryheros/dnsnova/internal/locality"
	"github.com/harryheros/dnsnova/internal/stats"
)

// Config configures a Recursor. It can be replaced at run time.
type Config struct {
	// DNSSEC validates answers; bogus ones become SERVFAIL.
	DNSSEC bool
	// QNameMinimisation sends each server only as much of the name as it
	// needs (RFC 9156).
	QNameMinimisation bool
	// IPv6 also contacts servers over IPv6.
	IPv6 bool
	// BlockPrivate refuses to send queries to private and shared address
	// space (RFC 1918, RFC 6598, unique local IPv6). Loopback, link-local,
	// multicast and unspecified addresses are always refused.
	BlockPrivate bool
	// Allow lists networks that may be contacted even so.
	Allow []netip.Prefix
	// RootHints replace the built-in root server addresses.
	RootHints []netip.Addr
	// TrustAnchors replace the built-in root DS records ("tag alg digesttype hex").
	TrustAnchors []string
	// CacheSize is the number of RRsets kept.
	CacheSize int
	// ECS is an EDNS Client Subnet option (dnsmsg.ClientSubnet) sent with
	// every question for a name's records, so that name servers answer for
	// that network. It is one fixed network for everyone: the cache holds
	// that one view, and is cleared when it changes.
	ECS []byte
	// ClientSubnets takes each client's own network from the client subnet
	// option of the query given to Exchange (the resolver puts it there):
	// the client's own chain is asked with it, and neither comes from nor
	// goes into the shared cache, as with ExchangeSubnet; the lookups made
	// on the way are shared and carry none. The response says how far the
	// answer holds (RFC 7871 7.3.1), for the resolver to keep it by network.
	ClientSubnets bool
	// NTAs are negative trust anchors (RFC 7646): domains (wire format,
	// lowercase) whose answers are not validated, for a domain whose
	// DNSSEC is known to be broken.
	NTAs []string
	// Cookies sends DNS Cookies (RFC 7873) to authoritative servers and
	// checks the ones they return.
	Cookies bool
	// Locality turns private locality on (see package locality and
	// locality.go). Nil: off.
	Locality *LocalityConfig
}

// Stats are counters for monitoring.
type Stats struct {
	Queries       atomic.Int64 // sent to authoritative servers
	Timeouts      atomic.Int64
	TCP           atomic.Int64
	Secure        atomic.Int64 // answers to clients, by DNSSEC result
	Insecure      atomic.Int64
	Bogus         atomic.Int64
	CacheHits     atomic.Int64
	CacheMisses   atomic.Int64
	BudgetReached atomic.Int64
	Aggressive    atomic.Int64 // answered from validated NSEC records (RFC 8198)
	Spoofed       atomic.Int64 // UDP queries that drew forged answers and went to TCP
	// UDP answers whose DNS Cookie gave them away (asked again over TCP):
	// another client cookie, or none from a server that always sends one
	CookieMismatch atomic.Int64
	CookieMissing  atomic.Int64
	// UDP answers dropped as forged or doubtful while the genuine one was
	// waited for (an injector on the path, see pick)
	Forged atomic.Int64
	// answers that no name server sends, over UDP and TCP alike: the
	// network answers in the servers' place (port 53 intercepted)
	Rewritten atomic.Int64
	// doubtful UDP answers used because the server does not answer over
	// TCP (refused or silent): some load balancers
	NoTCP atomic.Int64
	// Lookups: how long lookups that asked name servers took, end to end
	// (answers from the cache are not counted). RTT: how long name servers
	// took to reply. Lock-free: a few atomic additions per lookup.
	Lookups *stats.Histogram
	RTT     *stats.Histogram
	// a server that timed out asked once more (none other answered), and
	// how often it then replied
	Retries         atomic.Int64
	RetriesAnswered atomic.Int64
	// the next server asked too because the first took clearly longer
	// than it usually does, and how often its answer was the one used
	Hedges    atomic.Int64
	HedgesWon atomic.Int64
}

// Recursor is safe for concurrent use.
type Recursor struct {
	cfg     atomic.Pointer[Config]
	anchors atomic.Pointer[rrset]
	// clockOff: see ClockOff (clock.go)
	clockOff atomic.Int64
	sets     *ttlMap[*cachedSet]
	wilds    *ttlMap[*cachedSet] // validated wildcard RRsets, by wildcard name (RFC 8198)
	negs     *ttlMap[*negEntry]
	keys     *ttlMap[*keyEntry]
	delegs   *ttlMap[*delegation]
	infra    *infra
	fl       flights
	// epoch goes up when the caches are cleared, because what they hold is
	// no longer wanted or no longer trusted. A lookup notes it before it
	// begins (task.epoch), and one from before then adds nothing any more.
	epoch atomic.Uint64
	// private locality (locality.go): nil when off; the answers for every
	// view of names whose answers vary; delegations learned through one
	// path (keyed by zone and view)
	loc     atomic.Pointer[locState]
	locGen  atomic.Uint64 // the last locState.gen given
	lsets   *ttlMap[*locEntry]
	vdelegs *ttlMap[*delegation]
	// netMu orders a change of the exits against clients' resolutions (see
	// setLocality): no lookup sees two sets of them.
	netMu sync.RWMutex
	Stats Stats
	log   *slog.Logger
	now   func() time.Time
	port  uint16 // 53; tests use another
	socks sockPool
	nsecs nsecIndex
	// what saves round trips (ahead.go): names known not to be zone cuts
	// (and the zone they are in), zones whose servers need the full name,
	// zones whose servers are all silent, and how many hedges may be sent
	nocuts *ttlMap[string]
	fulls  *ttlMap[struct{}]
	silent silentZones
	hedges hedgeBudget
	// renewing: a top-level domain's name servers are being asked for again
	renewing atomic.Bool

	failures failureLog // names that failed validation, for the admin

	cookieKey [32]byte // makes the client cookies (RFC 7873)
	v6down    atomic.Int64
	v6ok      atomic.Int64 // unix nanos of the last answer over IPv6
	v6fails   atomic.Int64 // IPv6 timeouts in a row
	// hostV6 reports whether this machine has an IPv6 address that can
	// reach the internet; checked at most once a minute (v6Checked)
	hostV6    func() bool
	v6Checked atomic.Int64
	v6Host    atomic.Bool
	lastOK    atomic.Int64 // unix nanos of the last answer from any server
	// unix nanos of the last rewritten answer (Intercepted), and of the
	// last warning about it in the log
	rewrittenAt   atomic.Int64
	rewriteWarned atomic.Int64
	// the last name that drew a forged answer and no TCP answer below the
	// root (takenOver)
	unanswered atomic.Pointer[unansweredName]
	failRun    atomic.Int64 // queries without an answer since then
	// send is replaced by tests.
	send func(ctx context.Context, addr netip.AddrPort, q []byte, tcp bool) ([]byte, error)
}

// Built-in root DS records: KSK-2017 and KSK-2024 (in use since 11 October
// 2026), as published by IANA.
var builtinAnchors = []string{
	"20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
	"38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
}

// Root server addresses (IANA root hints).
var builtinRoots = []string{
	"198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10", "192.5.5.241", "192.112.36.4",
	"198.97.190.53", "192.36.148.17", "192.58.128.30", "193.0.14.129", "199.7.83.42", "202.12.27.33",
	"2001:503:ba3e::2:30", "2801:1b8:10::b", "2001:500:2::c", "2001:500:2d::d", "2001:500:a8::e", "2001:500:2f::f",
	"2001:500:12::d0d", "2001:500:1::53", "2001:7fe::53", "2001:503:c27::2:30", "2001:7fd::1", "2001:500:9f::42",
	"2001:dc3::35",
}

// ParseAnchor checks a trust anchor in the form used by Config.TrustAnchors.
func ParseAnchor(s string) ([]byte, error) {
	f := strings.Fields(s)
	if len(f) != 4 {
		return nil, errors.New(`want "key-tag algorithm digest-type digest"`)
	}
	tag, err1 := strconv.ParseUint(f[0], 10, 16)
	alg, err2 := strconv.ParseUint(f[1], 10, 8)
	dt, err3 := strconv.ParseUint(f[2], 10, 8)
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, errors.New("key tag, algorithm and digest type must be numbers")
	}
	want := map[uint64]int{digestSHA1: 20, digestSHA256: 32, digestSHA384: 48}[dt]
	if want == 0 {
		return nil, errors.New("digest type must be 1 (SHA-1), 2 (SHA-256) or 4 (SHA-384)")
	}
	dig, err := hex.DecodeString(f[3])
	if err != nil || len(dig) != want {
		return nil, fmt.Errorf("the digest must be %d hexadecimal characters for digest type %d", want*2, dt)
	}
	return append([]byte{byte(tag >> 8), byte(tag), byte(alg), byte(dt)}, dig...), nil
}

// New returns a Recursor.
func New(c Config, log *slog.Logger) *Recursor {
	r := &Recursor{
		sets:    newTTLMap[*cachedSet](0),
		wilds:   newTTLMap[*cachedSet](10000),
		negs:    newTTLMap[*negEntry](0),
		keys:    newTTLMap[*keyEntry](10000),
		delegs:  newTTLMap[*delegation](0),
		infra:   newInfra(),
		lsets:   newTTLMap[*locEntry](20000),
		vdelegs: newTTLMap[*delegation](20000),
		nocuts:  newTTLMap[string](20000),
		fulls:   newTTLMap[struct{}](5000),
		Stats:   Stats{Lookups: stats.NewHistogram(), RTT: stats.NewHistogram()},
		log:     log,
		now:     time.Now,
		port:    53,
		hostV6:  hasGlobalIPv6,
	}
	r.sets.epoch, r.wilds.epoch, r.negs.epoch, r.keys.epoch, r.delegs.epoch = &r.epoch, &r.epoch, &r.epoch, &r.epoch, &r.epoch
	r.lsets.epoch, r.vdelegs.epoch, r.nocuts.epoch, r.fulls.epoch, r.nsecs.epoch = &r.epoch, &r.epoch, &r.epoch, &r.epoch, &r.epoch
	rand.Read(r.cookieKey[:])
	r.send = r.exchange
	r.SetConfig(c)
	return r
}

// SetConfig applies a new configuration; the caches are resized, and kept
// unless what they hold is for another network or was trusted otherwise.
func (r *Recursor) SetConfig(c Config) {
	if len(c.RootHints) == 0 {
		for _, s := range builtinRoots {
			c.RootHints = append(c.RootHints, netip.MustParseAddr(s))
		}
	}
	anchors := c.TrustAnchors
	if len(anchors) == 0 {
		anchors = builtinAnchors
	}
	ds := &rrset{name: "", typ: typeDS, class: m.ClassIN, ttl: 86400}
	for _, a := range anchors {
		if d, err := ParseAnchor(a); err == nil {
			ds.data = append(ds.data, d)
		}
	}
	// The resolver cannot work without remembering delegations and keys
	// (every query would start at the root), so a size of 0, which turns
	// the answer cache off, leaves this one at its default.
	size := c.CacheSize
	if size <= 0 {
		size = 100000
	}
	r.sets.setLimit(size / 2)
	r.negs.setLimit(size / 4)
	r.delegs.setLimit(size / 4)
	old := r.cfg.Load()
	r.cfg.Store(&c)
	r.anchors.Store(ds)
	r.setLocality(c.Locality)
	if old != nil && (!bytes.Equal(old.ECS, c.ECS) || old.DNSSEC != c.DNSSEC || fmt.Sprint(old.TrustAnchors) != fmt.Sprint(c.TrustAnchors) || fmt.Sprint(old.NTAs) != fmt.Sprint(c.NTAs) ||
		fmt.Sprint(old.RootHints) != fmt.Sprint(c.RootHints)) {
		r.ClearCache()
	}
}

// Healthy reports whether authoritative servers have been answering:
// false after a run of queries that all went unanswered (no network).
func (r *Recursor) Healthy() bool {
	return r.failRun.Load() < 20 || r.now().UnixNano()-r.lastOK.Load() < int64(30*time.Second)
}

// ClearCache forgets everything learned, and what lookups under way would
// still add. (They are not waited for: their clients are answered.)
func (r *Recursor) ClearCache() {
	r.epoch.Add(1)
	r.sets.clear()
	r.wilds.clear()
	r.negs.clear()
	r.keys.clear()
	r.delegs.clear()
	r.lsets.clear()
	r.vdelegs.clear()
	r.nocuts.clear()
	r.fulls.clear()
	r.silent.clear()
	r.nsecs.mu.Lock()
	r.nsecs.zones = nil
	r.nsecs.mu.Unlock()
}

// CacheSizes reports the number of RRsets, negative answers, zones with
// known keys, delegations and servers.
func (r *Recursor) CacheSizes() (sets, negs, keys, delegs, servers int) {
	return r.sets.len(), r.negs.len(), r.keys.len(), r.delegs.len(), r.infra.size()
}

// Janitor removes long-expired entries once a minute until ctx is done.
func (r *Recursor) Janitor(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			now := r.now()
			r.sets.sweep(now, time.Minute)
			r.negs.sweep(now, time.Minute)
			r.keys.sweep(now, time.Minute)
			r.delegs.sweep(now, time.Minute)
			r.wilds.sweep(now, time.Minute)
			r.nsecs.sweep(now)
			r.lsets.sweep(now, time.Minute)
			r.vdelegs.sweep(now, time.Minute)
			r.nocuts.sweep(now, 0)
			r.fulls.sweep(now, 0)
			r.silent.sweep(now)
			if lc := r.loc.Load(); lc != nil {
				lc.zones.sweep(now)
			}
		}
	}
}

// Errors that mean "could not resolve", as opposed to a DNSSEC failure: a
// caller may then try upstreams instead.
var (
	ErrUnreachable = errors.New("no authoritative server answered")
	errBudget      = errors.New("too much work for one query")
	errLoop        = errors.New("lookup loop")
)

// task is the work done for one client query.
type task struct {
	budget    int // queries that may still be sent (see left)
	sigBudget int // signature checks that may still be made
	depth     int
	stack     map[string]bool // what is being looked up (enter)
	// a trace (Trace) records each step, reads nothing from the cache
	// (fresh) and joins no other lookup in flight
	trace *tracer
	fresh bool
	// private: the answer is for one client's network (ExchangeSubnet):
	// the client's own names neither come from nor go into the shared
	// cache (shared reports which lookups may use it)
	private bool
	// asked: when the first name server was asked (zero: answered from
	// the cache), for the lookup time; set there, so a cached answer costs
	// no clock reading
	asked time.Time
	// Private locality (locality.go). view: -1 for a client's lookup;
	// 0..n for the lookup made for one view when a name's answers vary
	// (0: from the server itself, i: through exit i). pinned: a measurement
	// through exit view (ExchangeExit), every zone below the top-level
	// domains asked there. clientView: the view of the client a client's
	// lookup is for. gen: the exits (locState.gen) those views are of.
	// splice: where an answer for every view was put into this lookup's
	// answer. (Nothing here points to an exit: a pointer read from the task
	// and kept would let every task's contents escape to the heap, a cost
	// on every query.)
	view       int
	pinned     bool
	clientView int
	gen        uint64
	splice     *splice
	// epoch: Recursor.epoch when it began; only while that is unchanged
	// does it add to the caches
	epoch uint64
	// check: the lookup in progress is validated (resolve)
	check bool
	// probing: the silent zone this lookup tries again. Should its servers
	// refuse the shortened name, they are asked for the full one at once:
	// the pause (silentZones) is for the other lookups.
	probing string
	// pool: the budgets once lookups made at the same time share them
	// (help); id: tells flights who waits for whom
	pool *pool
	id   uint64
	// scope: how far the answer to a client's network holds, the widest
	// scope any reply in its chain gave (RFC 7871 7.3.1)
	scope int
}

// shared reports whether this lookup may read and fill the shared cache:
// always, except for the names of a private task's own answer (depth 1).
// Lookups made on the way (name server addresses, DS, DNSKEY) are not
// specific to a network and are shared as usual.
func (t *task) shared() bool { return !t.private || t.depth > 1 }

const (
	maxQueriesPerTask = 150
	maxDepth          = 8
	maxCNAMEs         = 12
	maxReferrals      = 40
)

// newTask returns a task that adds to the caches as they are at epoch: read
// before the configuration, so that a task of the present epoch never works
// with an older one.
func newTask(epoch uint64) *task {
	return &task{budget: maxQueriesPerTask, sigBudget: maxValidations, view: -1, epoch: epoch}
}

// Exchange implements resolver.Exchanger: msg is a query (RD set, CD and DO
// as the client asked) and the response is built from the recursion.
func (r *Recursor) Exchange(ctx context.Context, msg []byte) ([]byte, error) {
	return r.answerQuery(ctx, msg, false, nil)
}

// subnetKey carries an EDNS Client Subnet option for one lookup: a
// client's own chain (depth 1). The lookups made on the way see onTheWay
// instead, and ask as any other lookup does.
type subnetKey struct{}

type onTheWay struct{}

// ExchangeSubnet answers msg as Exchange does, but for the network in ecs
// (an EDNS Client Subnet option, dnsmsg.ClientSubnet): name servers are
// asked for that network instead of Config.ECS, and the answer is neither
// taken from nor kept in the shared cache, so no other client ever gets
// it. It is for tools that measure how names resolve from a given network
// (server ecs.client_path).
func (r *Recursor) ExchangeSubnet(ctx context.Context, msg, ecs []byte) ([]byte, error) {
	return r.answerQuery(WithSubnet(ctx, ecs), msg, true, nil)
}

// WithSubnet returns ctx carrying ecs (an EDNS Client Subnet option): the
// lookups made with it (Trace, ExchangeSubnet) ask name servers for that
// network instead of Config.ECS.
func WithSubnet(ctx context.Context, ecs []byte) context.Context {
	return context.WithValue(ctx, subnetKey{}, ecs)
}

// pin, when set, asks every zone below the top-level domains through
// that exit (ExchangeExit).
func (r *Recursor) answerQuery(ctx context.Context, msg []byte, private bool, pin *exitPath) ([]byte, error) {
	epoch := r.epoch.Load()
	resp, err := r.answerOnce(ctx, msg, private, pin)
	if err != nil && epoch != r.epoch.Load() && ctx.Err() == nil {
		// The caches were cleared under it, and with them the way it had
		// come (which zone is above which): once more, from the start.
		return r.answerOnce(ctx, msg, private, pin)
	}
	return resp, err
}

func (r *Recursor) answerOnce(ctx context.Context, msg []byte, private bool, pin *exitPath) ([]byte, error) {
	q, rcode, err := m.ParseQuery(msg)
	if err != nil {
		return nil, err
	}
	r.netMu.RLock()
	defer r.netMu.RUnlock()
	epoch := r.epoch.Load()
	cfg := r.cfg.Load()
	flags := uint16(m.FlagQR|m.FlagRA) | q.Flags&(m.FlagRD|m.FlagCD)
	if rcode != 0 || q.Class != m.ClassIN {
		if rcode == 0 {
			rcode = m.RcodeRefused
		}
		return buildMessage(q.ID, flags|uint16(rcode&0xF), q.Name, q.Type, nil, nil, nil, q.EDNS, q.DO, nil), nil
	}
	if resp := r.special(q, flags); resp != nil {
		return resp, nil
	}
	// Always validated when DNSSEC is on, also with CD: what is cached is
	// shared by every client, and must be checked. CD only decides whether
	// data that fails is still given to this client (RFC 6840 5.9), in
	// respond.
	validate := cfg.DNSSEC && q.Flags&m.FlagCD == 0
	var echo []byte // the client subnet option the response says the scope in
	if cfg.ClientSubnets && !private && pin == nil {
		if p, ok, err := m.QueryClientSubnet(msg); err == nil && ok && p.Bits() > 0 {
			echo = m.ClientSubnet(p)
			ctx, private = WithSubnet(ctx, echo), true
		}
	}
	t := newTask(epoch)
	t.private = private
	// the exits stay these until the lookup is done (netMu)
	lc, x := r.loc.Load(), locality.VariantsFrom(ctx)
	if lc != nil {
		t.gen = lc.gen
	}
	switch {
	case pin != nil:
		if lc == nil || lc.exit(pin.view) != pin {
			return nil, errExitReplaced
		}
		t.view, t.pinned = pin.view, true
	case x == nil:
	case lc != nil && x.Layout == lc.layout:
		t.clientView = min(max(x.View, 0), len(lc.exits))
	default:
		// made for the views of other exits (settings changing): the server's
		// own answer, for this client only
		x.Discard()
		x = nil
	}
	ans, err := r.resolve(ctx, t, q.Name, q.Type, cfg.DNSSEC)
	if !t.asked.IsZero() { // name servers were asked: not from the cache
		r.Stats.Lookups.Observe(time.Since(t.asked))
	}
	if err != nil {
		if errors.Is(err, errBudget) {
			r.Stats.BudgetReached.Add(1)
		}
		return nil, err
	}
	if t.splice != nil && x != nil {
		x.Set(r.variants(lc, q, flags, t.splice, cfg.DNSSEC, validate))
	}
	resp := r.respond(q, flags, ans, validate)
	if echo != nil {
		echo[7] = byte(t.scope)
		resp = m.AddOptions(resp, echo)
	}
	return resp, nil
}

// answer is the result of a resolution.
type answer struct {
	rcode    int
	chain    []*cachedSet
	neg      *negEntry
	sec      security
	ede      uint16
	why      string
	until    []time.Time // expiry of each chain entry, for TTLs
	negUntil time.Time
}

func (r *Recursor) respond(q *m.Query, flags uint16, ans *answer, validate bool) []byte {
	switch ans.sec {
	case secSecure:
		r.Stats.Secure.Add(1)
	case secBogus:
		r.Stats.Bogus.Add(1)
	default:
		r.Stats.Insecure.Add(1)
	}
	if ans.sec == secBogus {
		r.failures.add(q.Name, q.Type, ans.ede, ans.why, r.now())
	}
	return r.message(q, flags, ans, validate)
}

// message builds the response to q from ans (respond, without counting).
func (r *Recursor) message(q *m.Query, flags uint16, ans *answer, validate bool) []byte {
	now := r.now()
	var ede []byte
	if ans.ede != 0 || ans.sec == secBogus {
		ede = m.EDE(ans.ede, ans.why)
	}
	if ans.sec == secBogus && validate {
		return buildMessage(q.ID, flags|m.RcodeServFail, q.Name, q.Type, nil, nil, nil, true, q.DO, ede)
	}
	if ans.sec == secSecure && validate {
		flags |= m.FlagAD
	}
	ttl := func(until time.Time, cap uint32) uint32 {
		left := until.Sub(now) / time.Second
		if left < 0 {
			left = 0
		}
		return min(uint32(left), cap)
	}
	var an, ns []rr
	for i, cs := range ans.chain {
		t := ttl(ans.until[i], cs.set.ttl)
		for _, rec := range cs.set.records() {
			rec.ttl = t
			an = append(an, rec)
		}
		if q.DO && !cs.synth {
			an = append(an, cs.set.sigRecords(t)...)
			// a wildcard expansion comes with the proof that the name itself
			// does not exist, so the client can check it too (RFC 4035 3.1.3.3)
			for _, p := range cs.proof {
				for _, rec := range p.records() {
					rec.ttl = t
					ns = append(ns, rec)
				}
				ns = append(ns, p.sigRecords(t)...)
			}
		}
	}
	if n := ans.neg; n != nil && n.soa != nil {
		t := ttl(ans.negUntil, n.soa.ttl)
		for _, rec := range n.soa.records() {
			rec.ttl = t
			ns = append(ns, rec)
		}
		if q.DO {
			ns = append(ns, n.soa.sigRecords(t)...)
			for _, p := range n.proof {
				for _, rec := range p.records() {
					rec.ttl = t
					ns = append(ns, rec)
				}
				ns = append(ns, p.sigRecords(t)...)
			}
		}
	}
	return buildMessage(q.ID, flags|uint16(ans.rcode&0xF), q.Name, q.Type, an, ns, nil, true, q.DO, ede)
}

// ---- names answered without asking anyone (RFC 6761, RFC 6303, RFC 7686, RFC 8375) ----

var localZones = func() []string {
	z := []string{"localhost", "invalid", "test", "onion", "local", "home.arpa",
		"10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa", "127.in-addr.arpa", "0.in-addr.arpa",
		"255.255.255.255.in-addr.arpa", "d.f.ip6.arpa", "c.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa",
		"a.e.f.ip6.arpa", "b.e.f.ip6.arpa", strings.Repeat("0.", 31) + "1.ip6.arpa", strings.Repeat("0.", 32) + "ip6.arpa"}
	for i := 16; i < 32; i++ {
		z = append(z, fmt.Sprintf("%d.172.in-addr.arpa", i))
	}
	for i := 64; i < 128; i++ {
		z = append(z, fmt.Sprintf("%d.100.in-addr.arpa", i))
	}
	out := make([]string, len(z))
	for i, s := range z {
		out[i] = m.WireName(strings.Split(s, ".")...)
	}
	return out
}()

var localhostWire = m.WireName("localhost")

func (r *Recursor) special(q *m.Query, flags uint16) []byte {
	for _, z := range localZones {
		if !isSub(q.Name, z) {
			continue
		}
		flags |= m.FlagAA
		soa := rr{name: z, typ: m.TypeSOA, class: m.ClassIN, ttl: 10800,
			data: append(append([]byte(localhostWire), 0, 6, 'n', 'o', 'b', 'o', 'd', 'y', 7, 'i', 'n', 'v', 'a', 'l', 'i', 'd', 0),
				0, 0, 0, 1, 0, 0, 14, 16, 0, 0, 4, 176, 0, 9, 58, 128, 0, 0, 42, 48)}
		if z == localhostWire {
			var data []byte
			switch q.Type {
			case m.TypeA:
				data = []byte{127, 0, 0, 1}
			case m.TypeAAAA:
				data = netip.IPv6Loopback().AsSlice()
			}
			if data != nil {
				return buildMessage(q.ID, flags, q.Name, q.Type,
					[]rr{{name: q.Name, typ: q.Type, class: m.ClassIN, ttl: 10800, data: data}}, nil, nil, q.EDNS, q.DO, nil)
			}
			return buildMessage(q.ID, flags, q.Name, q.Type, nil, []rr{soa}, nil, q.EDNS, q.DO, nil)
		}
		return buildMessage(q.ID, flags|m.RcodeNXDomain, q.Name, q.Type, nil, []rr{soa}, nil, q.EDNS, q.DO, nil)
	}
	return nil
}

// ---- sending queries ----

// allowed reports whether queries may be sent to a.
//
// Addresses that are never a name server (unspecified, multicast,
// broadcast, 0.0.0.0/8) are refused whatever Allow says, and so is IPv6
// when it is off. Allow opens what is refused only because it is local:
// this machine, the link, and private networks.
func (r *Recursor) allowed(cfg *Config, a netip.Addr) bool {
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	if a.Is4() && a.As4()[0] == 0 {
		return false
	}
	if a.Is6() && !cfg.IPv6 {
		return false
	}
	for _, p := range cfg.Allow {
		if p.Contains(a) {
			return true
		}
	}
	if a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	if cfg.BlockPrivate && (a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a)) {
		return false
	}
	return true
}

// buildQuery writes a query to an authoritative server.
func buildQuery(id uint16, name string, qtype uint16, edns bool, options []byte) []byte {
	b := make([]byte, 0, m.HeaderLen+len(name)+5+11+len(options))
	arc := byte(0)
	if edns {
		arc = 1
	}
	b = append(b, byte(id>>8), byte(id), 0, 0, 0, 1, 0, 0, 0, 0, 0, arc)
	b = append(b, name...)
	b = append(b, 0, byte(qtype>>8), byte(qtype), 0, m.ClassIN)
	if edns {
		b = m.AppendOPT(b, m.EDNSSize, true, options)
	}
	return b
}

func be16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }
