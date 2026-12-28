package resolver

import (
	"strconv"
	"strings"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
)

// Names answered locally and never sent upstream:
//   - reverse zones of private, loopback, link-local and documentation
//     networks (RFC 6303, RFC 7793), so internal addresses don't leak;
//   - "localhost." (RFC 6761), "invalid." and "resolver.arpa." (RFC 9462).
var localZones = func() map[string]bool {
	z := map[string]bool{}
	add := func(dotted string) { z[toWire(dotted)] = true }
	for _, s := range []string{
		"10.in-addr.arpa", "168.192.in-addr.arpa", "127.in-addr.arpa", "0.in-addr.arpa",
		"254.169.in-addr.arpa", "2.0.192.in-addr.arpa", "100.51.198.in-addr.arpa",
		"113.0.203.in-addr.arpa", "255.255.255.255.in-addr.arpa",
		"d.f.ip6.arpa", "c.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa",
		"b.e.f.ip6.arpa", "8.b.d.0.1.0.0.2.ip6.arpa",
		"0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
		"localhost", "invalid", "resolver.arpa",
	} {
		add(s)
	}
	for i := 16; i <= 31; i++ {
		add(strconv.Itoa(i) + ".172.in-addr.arpa")
	}
	for i := 64; i <= 127; i++ { // 100.64.0.0/10, shared address space
		add(strconv.Itoa(i) + ".100.in-addr.arpa")
	}
	return z
}()

func toWire(dotted string) string { return m.WireName(strings.Split(dotted, ".")...) }

const localTTL = 10800

var (
	wireLocalhost = toWire("localhost")
	wireArpa      = "\x04arpa"
	wireInvalid   = "\x07invalid"

	wireIDServer     = toWire("id.server")
	wireHostnameBind = toWire("hostname.bind")
	// CH TXT locality.server: which view a client gets (private locality)
	wireLocality = toWire("locality.server")

	wireResolverArpa = toWire("resolver.arpa")
	wireDDR          = toWire("_dns.resolver.arpa")
)

// LocalDomainsSet builds a wire-format lookup table for local.domains.
func LocalDomainsSet(domains []string) map[string]bool {
	if len(domains) == 0 {
		return nil
	}
	out := make(map[string]bool, len(domains))
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if d != "" {
			out[toWire(d)] = true
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// isSingleLabel reports whether wire-format n has exactly one non-empty label
// (such as "printer", not the root "" and not "a.b").
func isSingleLabel(n string) bool {
	return len(n) > 0 && 1+int(n[0]) == len(n)
}

// isSingleLabelBlockedType reports whether qtype is a host address/endpoint
// lookup intercepted by local.block_single_label. Infrastructure queries for
// top-level domains (DS, DNSKEY, NS, SOA, etc.) are left to go upstream.
func isSingleLabelBlockedType(t uint16) bool {
	return t == m.TypeA || t == m.TypeAAAA || t == m.TypeHTTPS || t == m.TypeSVCB
}

// localAnswer returns a locally built response for q, or nil if q should be
// resolved upstream. Local answers never carry the AD bit.
func localAnswer(req []byte, q *m.Query, s *Settings) []byte {
	n := q.Name
	if n == wireDDR {
		if q.Type == m.TypeSVCB && len(s.DDR) > 0 {
			return m.AnswerMulti(req, q, 300, s.DDR)
		}
		return m.NegativeSOA(req, q, wireResolverArpa, localTTL, m.RcodeNoError)
	}
	if strings.HasSuffix(n, wireArpa) || strings.HasSuffix(n, wireLocalhost) || strings.HasSuffix(n, wireInvalid) {
		if zone, ok := matchZone(n); ok {
			if zone == wireLocalhost {
				switch q.Type {
				case m.TypeA:
					return m.Answer(req, q, localTTL, []byte{127, 0, 0, 1})
				case m.TypeAAAA:
					return m.Answer(req, q, localTTL, []byte{15: 1})
				}
				return m.NegativeSOA(req, q, zone, localTTL, m.RcodeNoError)
			}
			if n == zone {
				return m.NegativeSOA(req, q, zone, localTTL, m.RcodeNoError) // the apex exists
			}
			return m.NegativeSOA(req, q, zone, localTTL, m.RcodeNXDomain)
		}
	}
	if len(s.LocalDomains) > 0 {
		if zone, ok := matchZoneIn(n, s.LocalDomains); ok {
			return m.NegativeSOA(req, q, zone, localTTL, m.RcodeNXDomain)
		}
	}
	if s.BlockSingleLabel && isSingleLabel(n) && isSingleLabelBlockedType(q.Type) {
		return m.NegativeSOA(req, q, n, localTTL, m.RcodeNXDomain)
	}
	return nil
}

// matchZone finds the local zone that n (wire format) is in.
func matchZone(n string) (string, bool) {
	return matchZoneIn(n, localZones)
}

func matchZoneIn(n string, zones map[string]bool) (string, bool) {
	for i := 0; i < len(n); {
		if zones[n[i:]] {
			return n[i:], true
		}
		i += 1 + int(n[i])
	}
	return "", false
}

// isProbe reports whether name (wire format) is a single label directly
// under zone.
func isProbe(name, zone string) bool {
	if len(name) <= len(zone) || !strings.HasSuffix(name, zone) {
		return false
	}
	label := name[:len(name)-len(zone)]
	return int(label[0]) == len(label)-1
}

// ProbeToken returns the token of a probe name: its first label.
func ProbeToken(name string) string {
	if name == "" || int(name[0]) >= len(name) {
		return ""
	}
	return name[1 : 1+int(name[0])]
}

const (
	classCH = 3
	typeTXT = 16
)

// txt is the data of a TXT record holding s (at most 255 bytes).
func txt(s string) []byte {
	if len(s) > 255 {
		s = s[:255]
	}
	return append([]byte{byte(len(s))}, s...)
}
