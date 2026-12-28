package recursor

import (
	"context"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"hash/fnv"
	"io"
	"net/netip"
	"slices"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
)

// ---- the way to the top-level domains ----
//
// Every lookup of a name whose zone is not known starts at its top-level
// domain, so where that is should always be known: the root is asked again
// in the background before it is forgotten, and it is kept across a
// restart. (A copy of the whole root zone, RFC 8806, would do the same for
// all 1,400 of them, at the price of fetching two megabytes twice a day; a
// server's clients use a few dozen.)

// renewBefore: how long before it is forgotten the way to a top-level
// domain in use is asked for again (it is kept for a day at most).
const renewBefore = 2 * time.Hour

func (r *Recursor) renew(t *task, zone string) {
	if t.trace != nil || !r.renewing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer r.renewing.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), helpTime)
		defer cancel()
		h := newTask(r.epoch.Load())
		h.depth = 1 // never a client's own chain
		msg, err := r.query(ctx, h, r.rootDeleg(ctx, h), zone, m.TypeA, true)
		if err != nil {
			return
		}
		if d, ttl := referral(msg, "", zone); d != nil && d.zone == zone {
			d.signed = slices.ContainsFunc(msg.authority, func(a rr) bool { return a.typ == typeDS && a.name == zone })
			r.storeDeleg(h.epoch, d, ttl)
			r.storeReferralDS(h.epoch, msg, zone, "")
		}
	}()
}

// The file holds the root's and the top-level domains' name servers, their
// addresses, and until when; nothing below them, and nothing about who
// asked. After a header (magic, which root it is, count) for each: zone,
// expiration (Unix seconds), whether it is signed, and its name servers
// with their addresses (16 bytes each); then a CRC-32 of everything.

var tldMagic = [8]byte{'D', 'N', 'S', 'N', 'T', 'L', 'D', 1}

const maxTLDFile = 8 << 20

// rootID tells one root from another (recursion.root_hints, trust_anchors):
// what was learned from one is of no use with the other.
func (r *Recursor) rootID() uint64 {
	h := fnv.New64a()
	c := r.cfg.Load()
	fmt.Fprint(h, c.RootHints, c.TrustAnchors)
	return h.Sum64()
}

// SaveTLDs writes what is known of the way to the top-level domains to w
// and returns how many there were.
func (r *Recursor) SaveTLDs(w io.Writer) (int, error) {
	now := r.now()
	b := append([]byte(nil), tldMagic[:]...)
	b = binary.BigEndian.AppendUint64(b, r.rootID())
	b = binary.BigEndian.AppendUint32(b, 0)
	n := 0
	str := func(s string) { b = append(append(b, byte(len(s))), s...) }
	r.delegs.each(func(zone string, d *delegation, exp time.Time) {
		if labelCount(zone) > 1 || !now.Before(exp) || len(d.ns) > 255 {
			return
		}
		if zone == "" && !slices.ContainsFunc(d.ns, func(h nsHost) bool { return h.name != "" }) {
			return // the hints, not what the root said of itself
		}
		str(zone)
		b = binary.BigEndian.AppendUint64(b, uint64(exp.Unix()))
		b = append(b, byte(btoi(d.signed)), byte(len(d.ns)))
		for _, h := range d.ns {
			str(h.name)
			b = append(b, byte(len(h.addrs)))
			for _, a := range h.addrs {
				x := a.As16()
				b = append(b, x[:]...)
			}
		}
		n++
	})
	binary.BigEndian.PutUint32(b[16:], uint32(n))
	b = binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
	_, err := w.Write(b)
	return n, err
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ErrTLDFile is returned for a file that is damaged or not one.
var ErrTLDFile = fmt.Errorf("not a top-level domains file, or damaged")

// LoadTLDs reads a file written by SaveTLDs and returns how many it taught.
// Nothing is taken unless the whole file is intact and from the same root;
// entries no longer current are left out.
func (r *Recursor) LoadTLDs(rd io.Reader) (int, error) {
	b, err := io.ReadAll(io.LimitReader(rd, maxTLDFile+1))
	if err != nil {
		return 0, err
	}
	if len(b) < 24 || len(b) > maxTLDFile || [8]byte(b[:8]) != tldMagic ||
		crc32.ChecksumIEEE(b[:len(b)-4]) != binary.BigEndian.Uint32(b[len(b)-4:]) {
		return 0, ErrTLDFile
	}
	if binary.BigEndian.Uint64(b[8:]) != r.rootID() {
		return 0, nil
	}
	count := int(binary.BigEndian.Uint32(b[16:]))
	body := b[20 : len(b)-4]
	take := func(n int) []byte {
		if n > len(body) {
			body = nil
			return nil
		}
		x := body[:n:n]
		body = body[n:]
		return x
	}
	str := func() (string, bool) {
		l := take(1)
		if l == nil {
			return "", false
		}
		s := take(int(l[0]))
		return string(s), s != nil
	}
	now := r.now()
	type known struct {
		d   *delegation
		exp time.Time
	}
	var list []known
	for range count {
		zone, ok := str()
		head := take(10)
		if !ok || head == nil || zone != "" && !validWireName(zone) || labelCount(zone) > 1 {
			return 0, ErrTLDFile
		}
		d := &delegation{zone: zone, signed: head[8] == 1}
		exp := time.Unix(int64(binary.BigEndian.Uint64(head)), 0)
		for range head[9] {
			name, ok := str()
			n := take(1)
			if !ok || n == nil || !validWireName(name) {
				return 0, ErrTLDFile
			}
			h := nsHost{name: name}
			for range n[0] {
				a := take(16)
				if a == nil {
					return 0, ErrTLDFile
				}
				if len(h.addrs) < maxAddrsPerNS {
					h.addrs = append(h.addrs, netip.AddrFrom16([16]byte(a)).Unmap())
				}
			}
			d.ns = append(d.ns, h)
		}
		if len(d.ns) > 0 && now.Before(exp) && !exp.After(now.Add(maxCacheTTL*time.Second)) {
			list = append(list, known{d, exp})
		}
	}
	n := 0
	for _, k := range list {
		if _, exp, ok := r.delegs.get(k.d.zone); ok && now.Before(exp) {
			continue // learned since the start: newer
		}
		k.d.kept = k.exp.Sub(now)
		r.delegs.set(k.d.zone, k.d, k.exp)
		n++
	}
	return n, nil
}
