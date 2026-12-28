package recursor

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
)

// response is an authoritative server's answer to the full question.
type response struct {
	msg  *message
	zone string // the zone of the server that answered
}

// ---- delegations ----

func (r *Recursor) storeDeleg(epoch uint64, d *delegation, ttl uint32) {
	ttl = min(max(ttl, 5), 86400)
	d.kept = time.Duration(ttl) * time.Second
	r.delegs.setFor(epoch, d.zone, d, r.now().Add(time.Duration(ttl)*time.Second))
}

// rootDeleg returns the root servers, priming them first (RFC 8109).
func (r *Recursor) rootDeleg(ctx context.Context, t *task) *delegation {
	if d, exp, ok := r.delegs.get(""); ok && r.now().Before(exp) {
		return d
	}
	cfg := r.cfg.Load()
	hints := &delegation{zone: "", ns: []nsHost{{addrs: cfg.RootHints}}}
	v, _ := r.fl.do(ctx, t.who(), t.epoch, "prime", func() (any, error) {
		msg, err := r.query(ctx, t, hints, "", m.TypeNS, false)
		if err == nil && msg.rcode == m.RcodeNoError {
			if d, ttl := delegFrom(msg.answer, msg.additional, ""); d != nil &&
				slices.ContainsFunc(d.ns, func(h nsHost) bool { return len(h.addrs) > 0 }) {
				r.storeDeleg(t.epoch, d, ttl)
				return d, nil
			}
		}
		r.storeDeleg(t.epoch, hints, 60)
		return hints, nil
	})
	if d, ok := v.(*delegation); ok {
		return d
	}
	return hints
}

// delegFrom builds a delegation for zone from NS records and glue.
func delegFrom(nsRecs, glue []rr, zone string) (*delegation, uint32) {
	d := &delegation{zone: zone}
	ttl := uint32(86400)
	for _, rec := range nsRecs {
		if rec.typ != m.TypeNS || rec.name != zone {
			continue
		}
		host := lower(nameOf(rec.data))
		if slices.ContainsFunc(d.ns, func(h nsHost) bool { return h.name == host }) || len(d.ns) >= 20 {
			continue
		}
		ttl = min(ttl, rec.ttl)
		h := nsHost{name: host}
		for _, g := range glue {
			if g.name != host || (g.typ != m.TypeA && g.typ != m.TypeAAAA) {
				continue
			}
			if a, ok := netip.AddrFromSlice(g.data); ok && len(h.addrs) < maxAddrsPerNS && !slices.Contains(h.addrs, a.Unmap()) {
				h.addrs = append(h.addrs, a.Unmap())
			}
		}
		d.ns = append(d.ns, h)
	}
	if len(d.ns) == 0 {
		return nil, 0
	}
	return d, ttl
}

// nameOf returns the name at the start of record data (wire, no zero byte).
func nameOf(d []byte) []byte {
	for off := 0; off < len(d); {
		l := int(d[off])
		if l == 0 {
			return d[:off]
		}
		off += 1 + l
	}
	return nil
}

// closestDeleg returns the deepest known delegation for qname. DS lives in
// the parent zone, so for DS the zone of qname itself is skipped.
func (r *Recursor) closestDeleg(ctx context.Context, t *task, qname string, qtype uint16) *delegation {
	name := qname
	if qtype == typeDS && name != "" {
		name = parent(name)
	}
	if t.fresh {
		name = "" // a trace walks down from the root
	}
	now := r.now()
	view := -1
	lc := r.locOf(t)
	if lc != nil && t.view >= 0 {
		view = t.view // its own delegations first (private locality)
	}
	for name != "" {
		if view >= 0 {
			if d, exp, ok := r.vdelegs.get(vkey(name, view)); ok && now.Before(exp) {
				return d
			}
		}
		// a view takes no shared delegation that a zone whose answers vary
		// gave: kept before the zone was found to vary, it is the server's
		// (content networks delegate to name servers near whoever asks).
		// The zone above is asked instead, for the view's own.
		if d, exp, ok := r.delegs.get(name); ok && now.Before(exp) && (view < 0 || !lc.zones.marked(parent(name))) {
			if parent(name) == "" && exp.Sub(now) < min(renewBefore, d.kept/10) && !t.fresh {
				r.renew(t, name)
			}
			return d
		}
		name = parent(name)
	}
	return r.rootDeleg(ctx, t)
}

// ---- iteration ----

// iterate asks authoritative servers, following referrals from the closest
// known delegation, until one answers qname/qtype (or says it does not exist).
func (r *Recursor) iterate(ctx context.Context, t *task, qname string, qtype uint16) (*response, error) {
	key := "i" + tkey(qname, qtype)
	if !t.enter(key) {
		return nil, errLoop
	}
	defer delete(t.stack, key)
	if t.fresh || !t.shared() { // a trace, or one network's answer, joins no other lookup
		return r.iterateOnce(ctx, t, qname, qtype)
	}
	fkey := key
	switch {
	case t.view >= 0: // one view of a fork joins only lookups for that view
		fkey += string([]byte{1, byte(t.view)})
	case r.forkable(t): // a client's own chain, which may fork
		fkey += "\x02"
	}
	v, err := r.fl.do(ctx, t.who(), t.epoch, fkey, func() (any, error) { return r.iterateOnce(ctx, t, qname, qtype) })
	if err != nil {
		return nil, err
	}
	return v.(*response), nil
}

func (r *Recursor) iterateOnce(ctx context.Context, t *task, qname string, qtype uint16) (*response, error) {
	cfg := r.cfg.Load()
	d := r.closestDeleg(ctx, t, qname, qtype)
	known := d.zone
	minimize := cfg.QNameMinimisation
	steps := 0
	// tripped: this zone's servers did not answer the shortened name, or
	// denied it; if they then answer the full one, it is remembered
	tripped, denied := false, false
	enter := func() { // a zone reached: what is known below it already
		if t.check && d.signed {
			r.keysAhead(t, d.zone)
		}
		if minimize && !t.fresh {
			if r.fullNames(d.zone) {
				minimize = false
			} else {
				known = r.belowCuts(d.zone, known, qname)
			}
		}
	}
	enter()
	for i := 0; i < maxReferrals; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sendName, sendType := qname, qtype
		if minimize && steps < 10 && labelCount(qname) > labelCount(known)+1 {
			sendName, sendType = ancestorAt(qname, labelCount(known)+1), m.TypeA
			steps++
		}
		if lc := r.locOf(t); lc != nil && qtype != typeDS && qtype != typeDNSKEY && r.forkable(t) {
			if zone, ok := lc.zones.markedAt(d.zone); ok {
				// answers vary from here down: the rest is resolved for
				// every view (fork)
				return nil, &errFork{zone: zone}
			}
		}
		msg, err := r.queryOnce(ctx, t, d, sendName, sendType, sendName != qname)
		if err == nil && t.depth == 1 && msg.scope > t.scope {
			t.scope = msg.scope // the client's own chain: its answer holds no further
		}
		if err == nil && t.view < 0 && !t.pinned && !t.private && !t.fresh {
			if lc := r.loc.Load(); lc != nil {
				r.maybeProbe(lc, d, sendName, sendType, msg, sendName != qname)
			}
		}
		if err != nil {
			if sendName != qname && errors.Is(err, ErrUnreachable) {
				// no server gave a usable reply to the shortened name (some
				// mishandle names that only exist as part of longer ones):
				// ask for the full name instead
				minimize = false
				tripped = true
				continue
			}
			return nil, err
		}
		if child, ttl := referral(msg, d.zone, sendName); child != nil {
			if qtype == typeDS && child.zone == qname {
				return nil, ErrUnreachable // the parent must answer DS itself
			}
			child.signed = slices.ContainsFunc(msg.authority, func(a rr) bool { return a.typ == typeDS && a.name == child.zone })
			if v := r.storeView(t, d.zone); v >= 0 {
				// learned through an exit, or below a zone whose answers
				// vary: kept for this view only
				r.vdelegs.setFor(t.epoch, vkey(child.zone, v), child, r.now().Add(time.Duration(min(max(ttl, 5), 86400))*time.Second))
			} else if v == -1 && (!t.private || msg.scope == 0) {
				// (a referral made for one client's network is that
				// lookup's alone)
				r.storeDeleg(t.epoch, child, ttl)
			}
			r.storeReferralDS(t.epoch, msg, child.zone, d.zone)
			if tripped && !t.fresh {
				r.noteFullNames(t.epoch, d.zone)
			}
			tripped, denied = false, false
			d, known = child, child.zone
			enter()
			continue
		}
		if sendName != qname {
			switch {
			case msg.rcode == m.RcodeNXDomain && hasDenial(msg):
				// RFC 8020: nothing exists below a name that does not
				// exist. Signed zones prove it; unsigned ones are asked
				// again with the full name, as some servers get this wrong.
				return &response{msg: msg, zone: d.zone}, nil
			case msg.rcode == m.RcodeNoError && !hasAlias(msg, sendName):
				known = sendName // no zone cut here; one label further
				if !t.fresh {
					r.noteNoCut(t.epoch, sendName, d.zone, msg)
				}
			default:
				minimize = false
				if msg.rcode == m.RcodeNXDomain {
					tripped, denied = true, true
				}
			}
			continue
		}
		if tripped && (!denied || msg.rcode != m.RcodeNXDomain) && !t.fresh {
			r.noteFullNames(t.epoch, d.zone)
		}
		return &response{msg: msg, zone: d.zone}, nil
	}
	return nil, errBudget
}

func hasDenial(msg *message) bool {
	for _, a := range msg.authority {
		if a.typ == typeNSEC || a.typ == typeNSEC3 {
			return true
		}
	}
	return false
}

func hasAlias(msg *message, name string) bool {
	for _, a := range msg.answer {
		if (a.typ == m.TypeCNAME && a.name == name) || (a.typ == typeDNAME && isSub(name, a.name)) {
			return true
		}
	}
	return false
}

// referral returns the delegation a response refers to: NS records for a
// zone below the server's zone that contains qname, and no answer.
func referral(msg *message, zone, qname string) (*delegation, uint32) {
	if msg.rcode != m.RcodeNoError || msg.aa() {
		return nil, 0
	}
	for _, a := range msg.answer {
		if a.name == qname {
			return nil, 0
		}
	}
	for _, a := range msg.authority {
		if a.typ == m.TypeSOA {
			return nil, 0
		}
	}
	for _, a := range msg.authority {
		if a.typ == m.TypeNS && a.name != zone && isSub(a.name, zone) && isSub(qname, a.name) {
			return delegFrom(msg.authority, msg.additional, a.name)
		}
	}
	return nil, 0
}

// storeReferralDS keeps the DS records (or the proof there are none) that
// came with a referral, saving a query when the child is validated.
func (r *Recursor) storeReferralDS(epoch uint64, msg *message, child, zone string) {
	if !r.cfg.Load().DNSSEC {
		return
	}
	sets := groupRRsets(msg.authority)
	now := r.now()
	for _, s := range sets {
		if s.name == child && s.typ == typeDS && len(s.sigs) > 0 {
			cs := &cachedSet{set: s, zone: zone, orig: s.ttl}
			r.sets.setFor(epoch, tkey(child, typeDS), cs, now.Add(time.Duration(min(s.ttl, 86400))*time.Second))
			return
		}
	}
	var proof []*rrset
	ttl := uint32(3600)
	for _, s := range sets {
		if (s.typ == typeNSEC || s.typ == typeNSEC3) && len(s.sigs) > 0 {
			proof = append(proof, s)
			ttl = min(ttl, s.ttl)
		}
	}
	if len(proof) > 0 {
		ne := &negEntry{rcode: m.RcodeNoError, proof: proof, zone: zone, orig: ttl}
		r.negs.setFor(epoch, tkey(child, typeDS), ne, now.Add(time.Duration(ttl)*time.Second))
	}
}

// scrub drops records outside the zone of the server that sent them (they
// could be used to poison the cache) and everything in the additional
// section but addresses.
func scrub(msg *message, zone string) {
	keep := func(rrs []rr, addrOnly bool) []rr {
		out := rrs[:0]
		for _, x := range rrs {
			if !isSub(x.name, zone) {
				continue
			}
			if addrOnly && x.typ != m.TypeA && x.typ != m.TypeAAAA {
				continue
			}
			out = append(out, x)
		}
		return out
	}
	msg.answer = keep(msg.answer, false)
	msg.authority = keep(msg.authority, false)
	msg.additional = keep(msg.additional, true)
}

// usable reports whether a response from a server for zone is an answer,
// a negative answer or a referral, rather than a lame reply.
func usable(msg *message, zone, qname string) bool {
	if msg.aa() {
		return true
	}
	if child, _ := referral(msg, zone, qname); child != nil {
		return true
	}
	// some servers leave AA off answers (load balancers answering for a
	// zone delegated to them): an answer for the very name asked, from a
	// server of the zone it was delegated to (scrub has dropped anything
	// outside the zone), is as good as one with AA
	for _, a := range msg.answer {
		if a.name == qname {
			return true
		}
	}
	// and off negative answers; accept them with an SOA
	for _, a := range msg.authority {
		if a.typ == m.TypeSOA && isSub(qname, a.name) && len(msg.answer) == 0 {
			return true
		}
	}
	return false
}

// query asks the servers of d, best first, until one gives a usable reply.
//
// When none did and some only timed out, the best of those is asked once
// more, given three times its usual round trip (400 ms to 2 s; 1 s when not
// known): a lost packet is not a dead server, nor a slow one, and a zone
// with one name server failed on the first loss where other resolvers
// retry. One server only, so that
// when all are down the error still comes in time for the upstreams to
// answer instead. Not one in backoff (three timeouts in a row: down, most
// likely), not IPv6 that may be broken, and not one that refused or
// answered without authority.
//
// For a shortened name (minimized, RFC 9156), a reply that is not usable
// says the server mishandles names that exist only as part of longer
// ones, as some load balancers do; it may well answer the full name. So
// it is not marked lame for the zone: the zone's other servers are asked,
// and if none answers, the caller asks for the full name (ErrUnreachable).
// Giving up on the first such reply would send the full name onwards,
// to every later server, because of one server.
func (r *Recursor) query(ctx context.Context, t *task, d *delegation, name string, qtype uint16, minimized bool) (*message, error) {
	return r.queryVia(ctx, t, d, name, qtype, minimized, r.pathFor(t, d.zone, qtype))
}

// queryVia is query through exit ex (nil: from here).
func (r *Recursor) queryVia(ctx context.Context, t *task, d *delegation, name string, qtype uint16, minimized bool, ex *exitPath) (*message, error) {
	cfg := r.cfg.Load()
	if ex == nil && t.trace == nil && (t.probing == "" || t.probing != d.zone) {
		probe, err := r.silent.wait(d.zone, r.now())
		if err != nil {
			return nil, &unreachable{zone: d.zone, name: name, qtype: qtype, servers: len(d.ns), why: []string{err.Error()}}
		}
		if probe {
			t.probing = d.zone
		}
	}
	// through an exit (private locality): its own sockets and what it knows
	// of the servers, which differ from here (round trips, cookies)
	in := r.infra
	if ex != nil {
		in = ex.infra
		ctx = withExit(ctx, ex)
	} else if exitOf(ctx) != nil {
		// what is looked up on the way (name server addresses, DS, keys) is
		// asked from here, also within a lookup through an exit
		ctx = withExit(ctx, nil)
	}
	if t.depth > 1 && ctx.Value(subnetKey{}) != nil {
		// a client's network goes only with its own chain: the lookups
		// made on the way (name server addresses) are every client's
		ctx = context.WithValue(ctx, subnetKey{}, onTheWay{})
	}
	addrs := ex.usableAddrs(r.serverAddrs(ctx, t, d, cfg, false))
	now := r.now()
	tried := 0
	var asked, timedOut []netip.Addr
	more, retried := false, false
	var retryWait time.Duration // for the server asked again
	var why []string            // what each server did, for the error when none answers
	heard := false              // a server replied, whatever it said
	note := func(a netip.Addr, s string) {
		if len(why) < 8 {
			why = append(why, a.String()+" "+s)
		}
	}

	// next takes the best server not yet asked (looking up the zone's
	// other name servers, then a timed-out one once more, when none is
	// left). With peek, it only says which, and takes nothing.
	next := func(peek bool) (netip.Addr, bool) {
		if len(addrs) == 0 && !more && !peek {
			// every address known failed: look up the zone's other name
			// servers (glueless ones are only partly looked up at first)
			more = true
			for _, a := range ex.usableAddrs(r.serverAddrs(ctx, t, d, cfg, true)) {
				if !slices.Contains(asked, a) {
					addrs = append(addrs, a)
				}
			}
		}
		if len(addrs) == 0 && !retried && len(timedOut) > 0 && !peek {
			// none answered, and some only timed out: the best once more
			retried = true
			addrs, timedOut = timedOut[:1], nil
			r.Stats.Retries.Add(1)
		}
		if len(addrs) == 0 {
			return netip.Addr{}, false
		}
		scores := make(map[netip.Addr]time.Duration, len(addrs))
		v6proven := r.v6Proven()
		for _, a := range addrs {
			scores[a] = in.score(a, d.zone, now)
			if a.Is6() && !v6proven {
				// IPv6 that may be silently broken: IPv4 first
				scores[a] += v6Penalty
			}
		}
		slices.SortStableFunc(addrs, func(a, b netip.Addr) int { return int(scores[a] - scores[b]) })
		a := addrs[0]
		if !peek {
			in.decay(addrs[1:], a)
		}
		if peek {
			// worth a hedge: not set aside (lame, failing), not IPv6 that
			// may be broken
			return a, scores[a] < hedgeWorth && (a.Is4() || v6proven)
		}
		addrs = addrs[1:]
		return a, true
	}

	// The best server is asked here, on this goroutine. Should it take
	// clearly longer than it usually does, the next is asked too, from a
	// goroutine of its own (hedge); from then on replies are handled here
	// one at a time, in the order they come, and the first good one is used.
	type reply struct {
		a      netip.Addr
		msg    *message
		err    error
		rtt    time.Duration
		before time.Duration // its usual round trip, before a failure raises it
		retry  bool
		hedge  bool
	}
	var replies chan *reply // made when the first hedge is set
	type flight struct {
		cancel  context.CancelCauseFunc
		started time.Time
	}
	var inflight map[netip.Addr]flight
	fly := func(a netip.Addr, f flight) {
		if inflight == nil {
			inflight = make(map[netip.Addr]flight, 2)
		}
		inflight[a] = f
	}
	defer func() {
		for _, f := range inflight {
			f.cancel(errCalledOff)
		}
	}()
	// hedged asks a from a goroutine of its own; a usable reply calls off
	// the question to the server asked before it (first).
	hedged := func(a netip.Addr, first context.CancelCauseFunc) flight {
		c, cancel := context.WithCancelCause(ctx)
		start := time.Now()
		rep := &reply{a: a, before: in.rtt(a), hedge: true}
		go func() {
			rep.msg, rep.err = r.ask(c, in, ex, a, d, name, qtype, 0)
			rep.rtt = time.Since(start)
			if first != nil && rep.err == nil && (rep.msg.rcode == m.RcodeNoError || rep.msg.rcode == m.RcodeNXDomain) {
				first(errCalledOff)
			}
			replies <- rep
		}()
		return flight{cancel: cancel, started: start}
	}
	// took notes a question sent: one fewer to send
	took := func(a netip.Addr) {
		t.spend()
		tried++
		asked = append(asked, a)
	}
	// armed is a hedge set to go if the server asked takes too long.
	type armed struct {
		mu    sync.Mutex
		off   bool // the server answered in time
		fired bool // too late: the next was asked
		b     netip.Addr
		f     flight // the question to b
		timer *time.Timer
	}
	hedgeable := func() bool {
		return !retried && t.trace == nil && tried < 8 && t.left() > 0 && r.hedges.left()
	}

	// handle deals with one reply: the answer to use, or nil to go on.
	handle := func(rp reply) (*message, error) {
		a, msg, err, rtt := rp.a, rp.msg, rp.err, rp.rtt
		if err == nil || errors.Is(err, errForgedAnswer) || !errors.Is(err, context.DeadlineExceeded) && !isTimeout(err) {
			heard = true
		}
		if err == nil {
			r.Stats.RTT.Observe(rtt)
			if rp.retry {
				r.Stats.RetriesAnswered.Add(1)
			}
		}
		if err != nil {
			if t.trace != nil {
				r.traceQuery(t, d.zone, a, name, qtype, rtt, nil, err, false)
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			var rw *rewritten
			switch {
			case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
				note(a, "timed out")
				if !retried && !in.backoff(a, r.now()) && (a.Is4() || r.v6Proven()) {
					if len(timedOut) == 0 {
						retryWait = time.Second
						if rp.before > 0 {
							retryWait = min(max(3*rp.before, 400*time.Millisecond), 2*time.Second)
						}
					}
					timedOut = append(timedOut, a)
				}
			case errors.As(err, &rw):
				note(a, "answer rewritten on the way: "+rw.why)
				if r.Intercepted() {
					// the other servers' answers go the same way
					return nil, &unreachable{zone: d.zone, name: name, qtype: qtype, servers: len(d.ns), why: why}
				}
			default:
				note(a, err.Error())
			}
			return nil, nil
		}
		if msg.rcode != m.RcodeNoError && msg.rcode != m.RcodeNXDomain {
			if t.trace != nil {
				r.traceQuery(t, d.zone, a, name, qtype, rtt, msg, nil, false)
			}
			note(a, m.RcodeString(msg.rcode))
			if !minimized {
				in.setLame(a, d.zone, now)
			}
			return nil, nil
		}
		scrub(msg, d.zone)
		if !usable(msg, d.zone, name) {
			if t.trace != nil {
				r.traceQuery(t, d.zone, a, name, qtype, rtt, msg, nil, true)
				if minimized {
					t.trace.retell("no usable reply to the shortened name")
				}
			}
			if minimized {
				note(a, "no usable reply to the shortened name")
				return nil, nil
			}
			in.setLame(a, d.zone, now)
			note(a, "not authoritative (lame)")
			return nil, nil
		}
		if qtype == typeDS {
			if child, _ := referral(msg, d.zone, name); child != nil && child.zone == name {
				// a DS question sent down to the child, which some servers do
				// wrongly (the parent holds DS): ask another of the parent's
				// servers. Not lame: it answers everything else.
				if t.trace != nil {
					r.traceQuery(t, d.zone, a, name, qtype, rtt, msg, nil, false)
				}
				note(a, "sent the DS question down")
				return nil, nil
			}
		}
		if t.trace != nil {
			r.traceQuery(t, d.zone, a, name, qtype, rtt, msg, nil, false)
		}
		if rp.hedge {
			r.Stats.HedgesWon.Add(1)
		}
		if ex == nil {
			r.silent.answered(d.zone)
		}
		return msg, nil
	}

	// the others have taken longer than the answer used: at least as long
	// as they have been waited for
	slowOthers := func() {
		for a, f := range inflight {
			in.slow(a, time.Since(f.started), r.now())
		}
	}
	for {
		if len(inflight) == 0 {
			// nothing in flight: ask the best server left, here
			if tried >= 8 {
				break
			}
			a, ok := next(false)
			if !ok {
				break
			}
			if t.left() <= 0 {
				return nil, errBudget
			}
			took(a)
			r.hedges.asked()
			wait := time.Duration(0)
			if retried {
				wait = retryWait
			}
			rp := reply{a: a, before: in.rtt(a), retry: retried}
			c := ctx
			var h *armed
			var first context.CancelCauseFunc
			if hedgeable() {
				if b, ok := next(true); ok {
					if replies == nil {
						// one reply from each question sent from a goroutine
						replies = make(chan *reply, 8)
					}
					c, first = context.WithCancelCause(ctx)
					h = &armed{b: b}
					h.timer = time.AfterFunc(r.hedgeAfter(in, a), func() {
						h.mu.Lock()
						defer h.mu.Unlock()
						if !h.off {
							h.fired, h.f = true, hedged(h.b, first)
						}
					})
				}
			}
			start := time.Now()
			if t.asked.IsZero() {
				t.asked = start
			}
			rp.msg, rp.err = r.ask(c, in, ex, a, d, name, qtype, wait)
			rp.rtt = time.Since(start)
			if h != nil {
				h.timer.Stop()
				h.mu.Lock()
				h.off = true
				fired, b, f := h.fired, h.b, h.f
				h.mu.Unlock()
				lost := rp.err != nil && calledOff(c)
				first(nil)
				if fired {
					if i := slices.Index(addrs, b); i >= 0 {
						addrs = slices.Delete(addrs, i, i+1)
					}
					took(b)
					r.Stats.Hedges.Add(1)
					r.hedges.spent()
					fly(b, f)
				}
				if lost {
					// the hedge has answered: its reply is next
					in.slow(a, rp.rtt, r.now())
					continue
				}
			}
			msg, err := handle(rp)
			if msg != nil {
				slowOthers()
			}
			if err != nil || msg != nil {
				return msg, err
			}
			continue
		}
		// a hedge in flight: wait for it (and hedge it in turn, if it is
		// the only one and takes clearly longer than it usually does)
		var hedge <-chan time.Time
		var timer *time.Timer
		if len(inflight) == 1 && hedgeable() {
			if _, ok := next(true); ok {
				for a, f := range inflight {
					timer = time.NewTimer(max(r.hedgeAfter(in, a)-time.Since(f.started), 0))
					hedge = timer.C
				}
			}
		}
		stop := func() {
			if timer != nil {
				timer.Stop()
			}
		}
		select {
		case rp := <-replies:
			stop()
			if _, ok := inflight[rp.a]; !ok {
				continue // called off already
			}
			inflight[rp.a].cancel(errCalledOff)
			delete(inflight, rp.a)
			msg, err := handle(*rp)
			if msg != nil {
				slowOthers()
			}
			if err != nil || msg != nil {
				return msg, err
			}
		case <-hedge:
			if b, ok := next(false); ok {
				took(b)
				r.Stats.Hedges.Add(1)
				r.hedges.spent()
				fly(b, hedged(b, nil))
			}
		case <-ctx.Done():
			stop()
			return nil, ctx.Err()
		}
	}
	if ex == nil && !minimized {
		t.probing = "" // it has tried, with the full name too
		if tried > 0 && !heard && r.Healthy() {
			r.silent.failed(d.zone, r.now())
		}
	}
	return nil, &unreachable{zone: d.zone, name: name, qtype: qtype, servers: len(d.ns), why: why}
}

// errCalledOff is why a query to a server is canceled when another
// server's answer is used.
var errCalledOff = errors.New("another server answered first")

// calledOff says whether ctx was canceled because another server's
// answer is used: not the server's failure.
func calledOff(ctx context.Context) bool {
	return errors.Is(context.Cause(ctx), errCalledOff)
}

// hedgeWorth: a server whose score is this or worse (set aside after
// failures, lame) is not asked as a hedge.
const hedgeWorth = 5 * time.Second

// hedgeAfter is how long a's reply is waited for before the next server is
// asked too: its usual round trip plus four times how much that varies
// (RFC 6298), at most twice the round trip and at least 20 ms more than it
// (jitter is no reason); 400 ms for a server not asked before. A steady
// server is hedged soon after a lost packet; an unsteady one no later than
// twice its round trip.
func (r *Recursor) hedgeAfter(in *infra, a netip.Addr) time.Duration {
	srtt, rttvar := in.rttStats(a)
	if srtt == 0 {
		return 400 * time.Millisecond
	}
	return max(min(2*srtt, srtt+4*rttvar), srtt+20*time.Millisecond)
}

// unreachable is ErrUnreachable with what happened: which zone's servers
// were asked, for what, and what each did. It is only made when a lookup
// fails, for the log and the trace.
type unreachable struct {
	zone, name string
	qtype      uint16
	servers    int // name servers of the zone
	why        []string
}

func (e *unreachable) Error() string {
	q := m.NameString(e.name) + " " + m.TypeString(e.qtype)
	if len(e.why) == 0 {
		return fmt.Sprintf("%s: no address to ask for any of the %d name servers of %s", q, e.servers, zoneName(e.zone))
	}
	return fmt.Sprintf("%s: no server of %s answered (%s)", q, zoneName(e.zone), strings.Join(e.why, "; "))
}

// ExtendedError is what the client is told (RFC 8914).
func (e *unreachable) ExtendedError() (uint16, string) {
	return m.EDENoReachable, "no name server of " + zoneName(e.zone) + " answered"
}

func (e *unreachable) Is(target error) bool { return target == ErrUnreachable }

// serverAddrs returns the addresses that may be asked for d, looking up
// the addresses of name servers that came without glue.
func (r *Recursor) serverAddrs(ctx context.Context, t *task, d *delegation, cfg *Config, more bool) []netip.Addr {
	var out []netip.Addr
	add := func(a netip.Addr) {
		if len(out) < maxAddrsPerZone && r.allowed(cfg, a) && !(a.Is6() && r.v6Down()) && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	type missingHost struct {
		name   string
		v4Only bool
	}
	var missing []missingHost
	for _, h := range d.ns {
		for _, a := range h.addrs {
			add(a)
		}
		if len(h.addrs) == 0 && h.name != "" {
			addrs := r.cachedAddrs(h.name, cfg)
			for _, a := range addrs {
				add(a)
			}
			switch {
			case isSub(h.name, d.zone): // in-zone names without glue cannot be found
			case len(addrs) == 0:
				missing = append(missing, missingHost{name: h.name})
			case more && !slices.ContainsFunc(addrs, netip.Addr.Is4):
				// only IPv6 known, and it failed: look up its IPv4 addresses only
				missing = append(missing, missingHost{name: h.name, v4Only: true})
			}
		}
	}
	if (len(out) >= 2 && !more) || len(missing) == 0 || t.depth >= maxDepth-2 {
		return out
	}
	// glueless: look up a few name servers (NXNSAttack: not all of them).
	// With more (the addresses known so far all failed), up to six.
	rand.Shuffle(len(missing), func(i, j int) { missing[i], missing[j] = missing[j], missing[i] })
	limit := 3
	if more {
		limit = 6
	}
	missing = missing[:min(limit, len(missing))]
	types := []uint16{m.TypeA}
	if cfg.IPv6 && !r.v6Down() {
		types = append(types, m.TypeAAAA)
	}
	enough := 2 // addresses, from two name servers at once
	if more {
		enough = maxAddrsPerZone
	}
	have := len(out)
	for len(missing) > 0 && (len(out) == have || len(out) < enough) {
		n := min(2, len(missing))
		batch := missing[:n]
		hosts := make([]string, n)
		batchTypes := types
		allV4Only := true
		for i, mh := range batch {
			hosts[i] = mh.name
			if !mh.v4Only {
				allV4Only = false
			}
		}
		if allV4Only {
			batchTypes = []uint16{m.TypeA}
		}
		for _, a := range r.lookupHosts(ctx, t, hosts, batchTypes, out) {
			add(a)
		}
		missing = missing[n:]
	}
	return out
}

func (r *Recursor) cachedAddrs(host string, cfg *Config) []netip.Addr {
	var out []netip.Addr
	types := []uint16{m.TypeA}
	if cfg.IPv6 {
		types = append(types, m.TypeAAAA)
	}
	now := r.now()
	for _, qt := range types {
		if cs, exp, ok := r.sets.get(tkey(host, qt)); ok && now.Before(exp) {
			for _, data := range cs.set.data {
				if a, ok := netip.AddrFromSlice(data); ok && len(out) < maxAddrsPerNS {
					out = append(out, a.Unmap())
				}
			}
		}
	}
	return out
}

// A name server name is taken at no more than maxAddrsPerNS addresses, a
// zone's servers at no more than maxAddrsPerZone (duplicates once): a zone
// whose many NS records share one long list of addresses cannot make each
// lookup sort and score hundreds.
const (
	maxAddrsPerNS   = 6
	maxAddrsPerZone = 32
)

// v6Down reports whether IPv6 is not to be used now: this machine has no
// IPv6 address that reaches the internet, or IPv6 failed recently.
func (r *Recursor) v6Down() bool {
	now := r.now()
	if !r.hasV6(now) {
		return true
	}
	return now.UnixNano() < r.v6down.Load()
}

// hasV6 checks the machine's addresses, at most once a minute: on a network
// without IPv6 (or with it turned off) no IPv6 server is ever tried.
func (r *Recursor) hasV6(now time.Time) bool {
	if last := r.v6Checked.Load(); last == 0 || now.Sub(time.Unix(0, last)) > time.Minute {
		r.v6Host.Store(r.hostV6())
		r.v6Checked.Store(now.UnixNano())
	}
	return r.v6Host.Load()
}

// hasGlobalIPv6 reports whether this machine can reach the internet over
// IPv6. Connecting a UDP socket sends nothing: the kernel only looks up the
// route, so this answers at once. No route (ENETUNREACH), IPv6 turned off
// (EAFNOSUPPORT) or a source address that is only link-local or a private
// ULA all mean no. The address is a root server's, which recursion asks
// anyway.
func hasGlobalIPv6() bool {
	c, err := net.Dial("udp6", "[2001:500:2::c]:53") // c.root-servers.net
	if err != nil {
		return false
	}
	defer c.Close()
	ap, err := netip.ParseAddrPort(c.LocalAddr().String())
	if err != nil {
		return false
	}
	ip := ap.Addr()
	return ip.IsGlobalUnicast() && !ip.IsPrivate()
}

// IPv6 can be configured yet broken: packets vanish instead of failing at
// once (a router announcing a route it does not carry). Every server asked
// over it would then cost a timeout, several per name. So IPv6 is preferred
// only after it has answered, and three timeouts in a row without any
// answer turn it off for v6Pause.
const (
	v6Penalty = 300 * time.Millisecond
	v6Pause   = 10 * time.Minute
)

func (r *Recursor) v6Proven() bool {
	ok := r.v6ok.Load()
	return ok != 0 && r.now().Sub(time.Unix(0, ok)) < v6Pause
}

// localV6Error reports errors that mean IPv6 cannot be used from here at
// all, rather than that one server failed: no route, a firewall rule,
// IPv6 turned off in the system, no address to send from.
func localV6Error(err error) bool {
	for _, e := range []syscall.Errno{syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EPERM, syscall.EACCES,
		syscall.EAFNOSUPPORT, syscall.EADDRNOTAVAIL, syscall.EPROTONOSUPPORT} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

func (r *Recursor) v6Result(a netip.Addr, err error, now time.Time) {
	if !a.Is6() {
		return
	}
	switch {
	case err == nil:
		r.v6ok.Store(now.UnixNano())
		r.v6fails.Store(0)
	case localV6Error(err):
		r.v6down.Store(now.Add(v6Pause).UnixNano())
	case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
		if r.v6fails.Add(1) >= 3 && !r.v6Proven() {
			r.v6down.Store(now.Add(v6Pause).UnixNano())
			r.v6fails.Store(0)
		}
	}
}

// ask sends one question to one server of d: over UDP, then TCP if the
// answer was truncated or looks forged; without EDNS for servers that do
// not support it.
//
// With DNS Cookies (RFC 7873) each question carries a client cookie made
// for this server, and the server cookie it gave last time. A UDP answer
// with another client cookie cannot be the server's: it is forged. A
// server that has always sent cookies but answers over UDP without one is
// doubted too; if its genuine TCP answer has no cookie either (anycast
// instances that differ), cookies are not insisted on for that server for
// an hour.
//
// Each UDP answer is judged as it arrives (see pick): forged ones are
// dropped while the genuine one, which an injector on the path cannot stop,
// is waited for. Only when none comes is the question asked over TCP.
// ask asks a, waiting up to wait for a UDP reply (0: as long as a's
// round trips call for).
func (r *Recursor) ask(ctx context.Context, in *infra, ex *exitPath, a netip.Addr, d *delegation, name string, qtype uint16, wait time.Duration) (*message, error) {
	now := r.now()
	cfg := r.cfg.Load()
	edns := in.useEDNS(a, now)
	ap := netip.AddrPortFrom(a, r.port)
	// The client subnet goes with questions for a name's records, not
	// with those that only find the way there (NS, DS, DNSKEY, SOA), nor
	// to the servers of the root and the top-level domains, which answer
	// the same for every network.
	var ecs []byte
	if edns && qtype != m.TypeNS && qtype != typeDS && qtype != typeDNSKEY && qtype != m.TypeSOA && labelCount(d.zone) > 1 {
		ecs = cfg.ECS
		if v, ok := ctx.Value(subnetKey{}).([]byte); ok { // ExchangeSubnet
			ecs = v
		}
		if ex != nil && ex.hint != nil { // a hint exit: the network of its place
			ecs = ex.hint
		}
	}
	plain := in.plain(a, now)
	noTCP := in.noTCP(a, now)
	// From a server without TCP, an unusual answer is taken at once only if
	// it came no sooner than the server answers: an injector on the path is
	// nearer, and answers first. One that came sooner waits, as any doubtful
	// answer does, and is used only if no other answer comes (pick).
	var noTCPAfter time.Duration
	if noTCP {
		noTCPAfter = max(0, in.rtt(a)*3/4-time.Millisecond)
	}
	// on a network that answers in the servers' place, nothing better
	// than an impossible answer is coming
	// (through a tunnel exit, the server's own network says nothing of its
	// path; a hint exit's questions take the server's)
	intercepted := !ex.tunnel() && r.Intercepted()
	cookies, badRetried := cfg.Cookies, false
	for attempt := 0; attempt < 5; attempt++ {
		opts, cc := ecs, []byte(nil)
		if cookies && edns {
			if c, sc, ok := in.cookieFor(a, now, r.clientCookie); ok {
				cc = c
				opts = append(append(make([]byte, 0, len(ecs)+4+8+len(sc)), ecs...), cookieOption(cc, sc)...)
			}
		}
		q := buildQuery(uint16(rand.Uint32()), name, qtype, edns, opts)
		sentEDNS, sentCookie := edns, cc
		var sawImpossible atomic.Value // why the last UDP answer could not be the server's
		var start time.Time
		var firstIn time.Duration // when the first answer came: the round trip
		judge := func(resp []byte) verdict {
			if firstIn == 0 {
				firstIn = time.Since(start)
			}
			msg, err := parseMessage(resp)
			if err != nil || msg.tc() {
				return vAccept // broken answers are dealt with below; truncated ones go to TCP anyway
			}
			v := vAccept
			if why := impossible(msg, d.zone, name, qtype); why != "" {
				sawImpossible.Store(why)
				v = vForged
				if intercepted {
					v = vGiveUp
				}
			} else if !plain {
				v, _ = r.doubt(in, msg, a, d, name, qtype, sentEDNS, sentCookie, now)
				if v == vSuspect && noTCP && time.Since(start) >= noTCPAfter {
					// merely unusual, from a server that cannot be asked
					// over TCP, and as late as its own answers come
					v = vAccept
				}
			}
			if v != vAccept {
				r.Stats.Forged.Add(1)
			}
			return v
		}
		overTCP := func() (*message, error) {
			c, cancel := context.WithTimeout(ctx, 2*in.timeout(a)+time.Second)
			resp, err := r.send(c, ap, q, true)
			cancel()
			if calledOff(ctx) { // another server answered first
				return nil, context.Cause(ctx)
			}
			r.Stats.TCP.Add(1)
			if err != nil {
				in.fail(a, now)
				return nil, err
			}
			return parseMessage(resp)
		}
		start = time.Now()
		udpWait := in.timeout(a)
		if wait > 0 {
			udpWait = wait
		}
		c, cancel := context.WithTimeout(withJudge(ctx, judge), udpWait)
		resp, err := r.send(c, ap, q, false)
		cancel()
		r.Stats.Queries.Add(1)
		if calledOff(ctx) {
			// another server answered first: nothing more to ask this one
			return nil, context.Cause(ctx)
		}
		tcp, doubted, usedKept := false, false, false
		var tcpStart time.Time
		switch {
		case errors.Is(err, ErrSpoofed):
			// Someone is guessing answers to this query: ask over TCP.
			r.Stats.Spoofed.Add(1)
			resp = nil
			fallthrough
		case errors.Is(err, ErrForged):
			// Only forged or doubtful answers came: ask over TCP, where
			// nothing can be forged from the path (an injector resets, at most).
			doubted = errors.Is(err, ErrForged)
			kept := resp // the one doubtful answer that came, if that is all
			if kept != nil && noTCP {
				// known not to answer over TCP, and nothing else came: use it
				r.Stats.NoTCP.Add(1)
				resp, err, usedKept = kept, nil, true
				break
			}
			wait := 2*in.timeout(a) + time.Second
			if kept != nil || noTCP {
				// with an answer in hand, or from a server that does not
				// answer over TCP, TCP gets a short chance: a few round
				// trips, not seconds
				wait = min(wait, max(tcpChance, 4*firstIn))
			}
			c, cancel := context.WithTimeout(ctx, wait)
			tcpStart = time.Now()
			resp, err = r.send(c, ap, q, true)
			cancel()
			if calledOff(ctx) {
				return nil, context.Cause(ctx)
			}
			r.Stats.TCP.Add(1)
			tcp = true
			if err != nil && kept != nil && ctx.Err() == nil && noTCPAnswer(err) {
				// The server answers over UDP, but not over TCP (some load
				// balancers): its doubtful answer, the only one that came
				// and with nothing forged beside it, is the genuine one.
				// An injector would have reset the connection instead.
				in.setNoTCP(a, now)
				r.Stats.NoTCP.Add(1)
				resp, err, tcp, usedKept = kept, nil, false, true
			}
		}
		if err != nil {
			if why, ok := sawImpossible.Load().(string); ok && tcp && ctx.Err() == nil && ex.tunnel() {
				// an exit's path answers in the servers' place: its clients get
				// the server's own answers instead
				ex.result(r, context.DeadlineExceeded, 0, now)
				return nil, &rewritten{why: why}
			}
			if why, ok := sawImpossible.Load().(string); ok && tcp && ctx.Err() == nil {
				r.failRun.Add(1)
				if r.takenOver(d.zone, name, now) {
					// UDP answered by someone else, and TCP blocked: the
					// network has taken over port 53 just the same
					r.noteRewritten(a, why, now)
					return nil, &rewritten{why: why}
				}
				// an injector on the path, which forges answers for this
				// name and resets its TCP connections; the genuine answer
				// was lost this time. Another server is asked, and nothing
				// is held against this one.
				return nil, fmt.Errorf("%w (%s) and no answer over TCP: %w", errForgedAnswer, why, err)
			}
			if calledOff(ctx) {
				// another server answered first: says nothing about this one
				return nil, err
			}
			if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
				r.Stats.Timeouts.Add(1)
			}
			in.fail(a, now)
			if ex != nil {
				ex.result(r, err, 0, now)
				return nil, err
			}
			r.v6Result(a, err, now)
			r.failRun.Add(1)
			return nil, err
		}
		msg, perr := parseMessage(resp)
		if perr == nil {
			if why := impossible(msg, d.zone, name, qtype); why != "" {
				// not from the server at all: someone in between answers
				// for it, over TCP too (or the answer would have been
				// dropped above)
				if ex.tunnel() {
					ex.result(r, context.DeadlineExceeded, 0, now)
					return nil, &rewritten{why: why}
				}
				r.noteRewritten(a, why, now)
				r.failRun.Add(1)
				return nil, &rewritten{why: why}
			}
		}
		rtt := time.Since(start)
		if usedKept {
			rtt = firstIn // the waits for TCP say nothing of how fast it answers
		} else if tcp && !tcpStart.IsZero() {
			rtt = time.Since(tcpStart) // nor does the wait for a UDP answer before it
		}
		in.ok(a, rtt, now)
		if ex != nil {
			ex.result(r, nil, rtt, now)
		} else {
			r.v6Result(a, nil, now)
			r.lastOK.Store(now.UnixNano())
			r.failRun.Store(0)
		}
		if perr != nil {
			in.setLame(a, "", now)
			return nil, perr
		}
		if msg.tc() && !tcp {
			if msg, err = overTCP(); err != nil {
				return nil, err
			}
			tcp = true
		}
		if doubted && !plain && !usedKept {
			// The genuine answer, over TCP, looks just like the doubted ones
			// did: that is how this server answers. Stop doubting it.
			if v, _ := r.doubt(in, msg, a, d, name, qtype, sentEDNS, nil, now); v != vAccept {
				in.setPlain(a, now)
				plain = true
			}
		}
		if cc != nil && usedKept {
			// no TCP to check a missing cookie against: not every
			// instance of this server sends one
			if msg.cookie == nil {
				in.cookieLoose(a, now)
			}
		} else if cc != nil {
			switch r.checkCookie(in, a, cc, msg, tcp, badRetried, now) {
			case cookieAgain: // BADCOOKIE: now with the server cookie it just gave
				badRetried = true
				continue
			case cookieTCP:
				if msg, err = overTCP(); err != nil {
					return nil, err
				}
				r.checkCookie(in, a, cc, msg, true, true, now) // learns from the genuine answer
			}
		}
		if msg.rcode == m.RcodeFormErr || msg.rcode == m.RcodeNotImp {
			switch {
			case ecs != nil: // a server that trips over the client subnet: ask without it
				ecs = nil
				continue
			case cc != nil: // or over the cookie
				in.setNoCookie(a, now)
				continue
			case edns && !msg.edns:
				in.setNoEDNS(a, now)
				edns = false
				continue
			}
		}
		if ecs != nil {
			msg.scope = scopeFor(ecs, msg.subnet)
			if ex != nil && ex.hint != nil {
				ex.noteHint(msg.subnet)
			}
		}
		return msg, nil
	}
	return nil, ErrUnreachable
}

// scopeFor returns how far an answer to a question sent with client subnet
// option sent holds (RFC 7871 7.3.1): the reply's scope, at most the
// length asked; 0, for everyone, when the reply has no option. A reply
// whose option is for another network is taken as for the network asked,
// the narrowest it can be.
func scopeFor(sent, got []byte) int {
	src := int(sent[6]) // sent: code, length, family, source length, scope, address
	if got == nil {
		return 0
	}
	if len(got) != len(sent)-4 || got[0] != sent[4] || got[1] != sent[5] || got[2] != sent[6] || string(got[4:]) != string(sent[8:]) {
		return src
	}
	return min(int(got[3]), src)
}

// tcpChance is the least time TCP is given when a doubtful UDP answer is
// already in hand.
const tcpChance = time.Second

// errForgedAnswer: an injector on the path answered, and the genuine answer
// was lost: the server is not silent.
var errForgedAnswer = errors.New("forged answer")

// noTCPAnswer reports whether a TCP exchange failed the way it does with a
// server that does not answer over TCP: refused (nothing listens), or no
// answer in time. A connection reset or closed after the question was sent
// is what injectors do, and does not count.
func noTCPAnswer(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, context.DeadlineExceeded) || isTimeout(err)
}

// rewritten is an answer that cannot have come from the server asked: the
// network answers in its place.
type rewritten struct{ why string }

func (e *rewritten) Error() string { return "answer rewritten on the way: " + e.why }

// rootServed are the zones that the root servers serve besides the root.
var rootServed = []string{m.WireName("arpa"), m.WireName("root-servers", "net")}

// impossible says why msg, an answer from a server of zone to name/qtype,
// cannot be that server's over any transport, or "" when it can be. Only
// what no genuine server sends counts here: these are what networks that
// take over port 53 give themselves away by.
func impossible(msg *message, zone, name string, qtype uint16) string {
	if msg.rcode != m.RcodeNoError && msg.rcode != m.RcodeNXDomain {
		return ""
	}
	if qtype != typeANY {
		for _, a := range msg.answer {
			if a.name == name && a.typ != qtype && a.typ != m.TypeCNAME && a.typ != typeDNAME && a.typ != typeRRSIG {
				return fmt.Sprintf("a %s record in answer to a question for %s", m.TypeString(a.typ), m.TypeString(qtype))
			}
		}
	}
	if zone != "" || slices.ContainsFunc(rootServed, func(z string) bool { return isSub(name, z) }) {
		return ""
	}
	// The root servers are authoritative for the root and refer every other
	// name to its top-level domain (RIPE Labs, "Detecting DNS root
	// manipulation", 2022).
	for _, a := range msg.answer {
		if a.name != "" && (a.typ == m.TypeA || a.typ == m.TypeAAAA || a.typ == m.TypeCNAME) {
			return "a root server answered " + m.NameString(a.name) + " with an address"
		}
	}
	if !msg.aa() {
		if child, _ := referral(msg, zone, name); child == nil {
			return "a root server answered " + m.NameString(name) + " without authority"
		}
	}
	return ""
}

// doubt judges a UDP answer by what injected forged answers look like
// and genuine ones from this server do not: vForged when it cannot be the
// server's, vSuspect when it is merely unlike it. The reason is for the
// trace. The same checks on a genuine (TCP) answer show whether the server
// simply answers that way (infra.setPlain).
func (r *Recursor) doubt(in *infra, msg *message, a netip.Addr, d *delegation, name string, qtype uint16, edns bool, cc []byte, now time.Time) (verdict, string) {
	if msg.rcode != m.RcodeNoError && msg.rcode != m.RcodeNXDomain {
		return vAccept, ""
	}
	if cc != nil {
		switch valid := len(msg.cookie) >= 8 && bytes.Equal(msg.cookie[:8], cc); {
		case msg.cookie != nil && !valid:
			return vForged, "another client's cookie"
		case msg.cookie == nil && in.cookieExpected(a, now):
			// an injector cannot send the right cookie, but instances of
			// one anycast server can differ: doubtful, not impossible
			return vSuspect, "no cookie from a server that always sends one"
		}
	}
	if qtype == m.TypeAAAA {
		for _, x := range msg.answer {
			if x.name == name && x.typ == m.TypeAAAA && len(x.data) == 16 && x.data[0] == 0x20 && x.data[1] == 0x01 && x.data[2] == 0 && x.data[3] == 0 {
				return vForged, "an address in 2001::/32 (Teredo), which injectors answer with"
			}
		}
	}
	answers := len(msg.answer) > 0
	unsigned := !slices.ContainsFunc(msg.answer, func(x rr) bool { return x.typ == typeRRSIG })
	isReferral := false
	if child, _ := referral(msg, d.zone, name); child != nil {
		isReferral = true
	}
	switch {
	case !isReferral && !msg.aa() && labelCount(d.zone) <= 1:
		// top-level domains (and the root) always answer with authority
		return vForged, "an answer without authority from a server of a top-level domain"
	case answers && unsigned && d.signed && edns && name != d.zone:
		// a signed zone signs its answers; an injector cannot
		return vForged, "an unsigned answer from a signed zone"
	case edns && !msg.edns:
		return vSuspect, "no EDNS in the answer"
	case answers && !msg.aa():
		return vSuspect, "an answer without authority"
	}
	return vAccept, ""
}

// noteRewritten counts an answer rewritten on the way, and says once in a
// while what it means.
func (r *Recursor) noteRewritten(a netip.Addr, why string, now time.Time) {
	r.Stats.Rewritten.Add(1)
	r.rewrittenAt.Store(now.UnixNano())
	if last := r.rewriteWarned.Load(); last != 0 && now.Sub(time.Unix(0, last)) < 10*time.Minute {
		return
	}
	r.rewriteWarned.Store(now.UnixNano())
	r.log.Warn("recursion: port 53 is intercepted by the network, so names cannot be resolved privately here; "+
		"use your own DNSNova elsewhere as an encrypted upstream (docs/restricted-networks.md)", "server", a.String(), "seen", why)
}

// unansweredName is a name that drew a forged answer and no TCP answer.
type unansweredName struct {
	name string
	at   int64 // unix nanos
}

// takenOver says whether a forged UDP answer with no TCP answer behind it,
// for name from a server of zone, shows that the network has taken over
// port 53 rather than an injector being on the path whose genuine answer
// was lost. Injectors forge answers for the names they target (and reset
// their TCP connections), never for what the root servers are asked (the
// root, a top-level domain); a network that takes over port 53 answers
// every question. So: at once at the root; below it, when a second name
// fails the same way and no server has answered in between.
func (r *Recursor) takenOver(zone, name string, now time.Time) bool {
	if zone == "" && labelCount(name) <= 1 {
		return true
	}
	prev := r.unanswered.Swap(&unansweredName{name: name, at: now.UnixNano()})
	return prev != nil && prev.name != name && prev.at >= r.lastOK.Load() && now.Sub(time.Unix(0, prev.at)) < 5*time.Minute
}

// Intercepted reports whether answers from name servers have been
// rewritten on the way lately: the network takes over port 53.
func (r *Recursor) Intercepted() bool {
	at := r.rewrittenAt.Load()
	return at != 0 && r.now().Sub(time.Unix(0, at)) < 5*time.Minute && at >= r.lastOK.Load()
}

// What to do after looking at an answer's cookie.
const (
	cookieOK    = iota
	cookieAgain // BADCOOKIE: ask again (once) with the new server cookie
	cookieTCP   // looks forged: ask over TCP
)

func (r *Recursor) checkCookie(in *infra, a netip.Addr, cc []byte, msg *message, tcp, retried bool, now time.Time) int {
	valid := len(msg.cookie) >= 8 && bytes.Equal(msg.cookie[:8], cc)
	switch {
	case msg.cookie != nil && !valid:
		if tcp {
			return cookieOK // a genuine answer with a broken cookie: nothing to learn
		}
		r.Stats.CookieMismatch.Add(1)
		return cookieTCP
	case valid:
		in.cookieGood(a, msg.cookie[8:])
		if msg.rcode == m.RcodeBadCookie && !retried {
			return cookieAgain
		}
		if msg.rcode == m.RcodeBadCookie && !tcp {
			return cookieTCP
		}
		return cookieOK
	case in.cookieExpected(a, now):
		if tcp {
			in.cookieLoose(a, now) // genuinely without one: not every instance does cookies
			return cookieOK
		}
		r.Stats.CookieMissing.Add(1)
		return cookieTCP
	}
	return cookieOK
}

// clientCookie is this resolver's client cookie for server a: from a
// secret made at start, different for every server, so that servers
// cannot link the questions they receive from it to each other's.
func (r *Recursor) clientCookie(a netip.Addr) []byte {
	mac := hmac.New(sha256.New, r.cookieKey[:])
	b := a.As16()
	mac.Write(b[:])
	return mac.Sum(nil)[:8]
}

func cookieOption(cc, sc []byte) []byte {
	o := binary.BigEndian.AppendUint16(nil, m.OptCookie)
	o = binary.BigEndian.AppendUint16(o, uint16(len(cc)+len(sc)))
	return append(append(o, cc...), sc...)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

var udpBufs = sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}

// exchange sends q to addr and waits for the matching answer: over UDP
// from the socket pool, over TCP on a new connection.
func (r *Recursor) exchange(ctx context.Context, addr netip.AddrPort, q []byte, tcp bool) ([]byte, error) {
	ex := exitOf(ctx)
	if !tcp {
		if ex.tunnel() {
			return ex.socks.exchangeUDP(ctx, addr, q)
		}
		return r.socks.exchangeUDP(ctx, addr, q)
	}
	var d net.Dialer
	if ex.tunnel() {
		l, ok := ex.local(addr.Addr())
		if !ok {
			return nil, errNoFamily
		}
		d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(l, 0))
	}
	conn, err := d.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		return nil, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(conn, lb[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	if !m.MatchResponse(q, resp) {
		return nil, errFormat
	}
	return resp, nil
}
