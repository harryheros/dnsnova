package resolver

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/harryheros/dnsnova/internal/config"
	m "github.com/harryheros/dnsnova/internal/dnsmsg"
)

// localTTLNames is short so that edits reach clients quickly.
const localTTLNames = 60

// LocalNames answers the names an administrator set in local.records (and
// local.hosts_files), such as "nas.home 192.168.1.5", without asking upstream.
// A name that is listed answers its A and AAAA records and has no records of
// other types; "*.x" covers every name below x, and an exact entry wins over a
// wildcard. Non-wildcard, non-unspecified entries also answer reverse PTR
// lookups (*.in-addr.arpa and *.ip6.arpa), hosts file aliases excepted.
type LocalNames struct {
	exact map[string][]netip.Addr // wire-format name
	wild  map[string][]netip.Addr // wire-format suffix, without the "*" label
	ptr   map[string][]string     // reverse arpa wire-format name -> target wire names (with trailing 0 byte)
}

// NewLocalNames builds the table, or returns nil when there is nothing in it.
func NewLocalNames(recs []config.LocalRecord) *LocalNames {
	if len(recs) == 0 {
		return nil
	}
	l := &LocalNames{
		exact: map[string][]netip.Addr{},
		wild:  map[string][]netip.Addr{},
		ptr:   map[string][]string{},
	}
	for _, r := range recs {
		if rest, ok := strings.CutPrefix(r.Name, "*."); ok {
			k := toWire(rest)
			if !slices.Contains(l.wild[k], r.Addr) {
				l.wild[k] = append(l.wild[k], r.Addr)
			}
			continue
		}
		k := toWire(r.Name)
		if !slices.Contains(l.exact[k], r.Addr) {
			l.exact[k] = append(l.exact[k], r.Addr)
		}
		if r.Addr.IsValid() && !r.Addr.IsUnspecified() && !r.Alias {
			arpa := reverseArpaWire(r.Addr)
			target := k + "\x00"
			if !slices.Contains(l.ptr[arpa], target) {
				l.ptr[arpa] = append(l.ptr[arpa], target)
			}
		}
	}
	return l
}

func reverseArpaWire(a netip.Addr) string {
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		return toWire(fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0]))
	}
	b := a.As16()
	const hex = "0123456789abcdef"
	labels := make([]string, 0, 34)
	for i := 15; i >= 0; i-- {
		labels = append(labels, string(hex[b[i]&0x0f]), string(hex[b[i]>>4]))
	}
	labels = append(labels, "ip6", "arpa")
	return m.WireName(labels...)
}

func (l *LocalNames) lookup(name string) ([]netip.Addr, bool) {
	if a, ok := l.exact[name]; ok {
		return a, true
	}
	// Walk up the labels: the longest matching wildcard wins.
	for i := 0; i < len(name); i += int(name[i]) + 1 {
		rest := name[i+int(name[i])+1:]
		if rest == "" {
			break
		}
		if a, ok := l.wild[rest]; ok {
			return a, true
		}
	}
	return nil, false
}

// answer returns the response for q, or nil when q's name is not listed.
func (l *LocalNames) answer(req []byte, q *m.Query) []byte {
	if q.Type == m.TypePTR {
		if targets, ok := l.ptr[q.Name]; ok {
			rd := make([][]byte, len(targets))
			for i, t := range targets {
				rd[i] = []byte(t)
			}
			return m.AnswerMulti(req, q, localTTLNames, rd)
		}
		// Not a listed reverse PTR entry: fall through to l.lookup so an
		// existing forward local name answers local NODATA instead of leaking upstream.
	}
	addrs, ok := l.lookup(q.Name)
	if !ok {
		return nil
	}
	var rd [][]byte
	for _, a := range addrs {
		switch {
		case q.Type == m.TypeA && a.Is4():
			b := a.As4()
			rd = append(rd, b[:])
		case q.Type == m.TypeAAAA && a.Is6():
			b := a.As16()
			rd = append(rd, b[:])
		}
	}
	if len(rd) == 0 { // the name exists here, with no records of this type
		return m.NegativeSOA(req, q, q.Name, localTTLNames, m.RcodeNoError)
	}
	return m.AnswerMulti(req, q, localTTLNames, rd)
}
