package resolver

import (
	"net/netip"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
	"github.com/harryheros/dnsnova/internal/locality"
)

// ---- each client's own network (EDNS Client Subnet, RFC 7871) ----
//
// With Settings.ClientSubnets, a client's network goes to the upstreams
// (or the recursion) with its query, and an answer is for the network its
// scope says (RFC 7871 7.3.1). Each kind is kept under a key of its own:
//
//	key                          scope 0, to a query with a client's network: for everyone
//	0xff 'z' key                 to a query without one: only for clients without one
//	0xff 's' bits len addr key   scope above 0: for the clients in that network
//	0xff 'i' key                 which scopes a name has answers for (an index)
//
// A client without a network (on a private one, or whose query's own
// option says /0) is asked for without one: the answer is for the server's
// own place, and RFC 7871 7.3.1 keeps it from everyone with a network.

// SubnetPolicy is how much of a client's address is sent.
type SubnetPolicy struct {
	Bits4, Bits6 int
}

// clientNet is what is sent for one client.
type clientNet struct {
	p    netip.Prefix // the network sent for the client; invalid: none
	src  netip.Prefix // the network in the client's own option, answered with the scope
	echo bool         // the query had an option: the response has one
}

// network works out the client's network: from the client subnet option
// of its query if there is one (/0: send none), from its address
// otherwise; cut to the policy's length, and none for a network not on the
// internet. A malformed option is an error (FORMERR).
func (sp *SubnetPolicy) network(req []byte, client netip.Addr) (clientNet, error) {
	var cn clientNet
	p, ok, err := m.QueryClientSubnet(req)
	if err != nil {
		return cn, err
	}
	if ok {
		cn.src, cn.echo = p, true
		if p.Bits() == 0 { // the client asks for its network not to be sent (RFC 7871 7.1.2)
			return cn, nil
		}
	} else {
		if !client.IsValid() {
			return cn, nil
		}
		a := client.Unmap()
		p = netip.PrefixFrom(a, a.BitLen())
	}
	bits := sp.Bits4
	if p.Addr().Is6() {
		bits = sp.Bits6
	}
	p = netip.PrefixFrom(p.Addr(), min(p.Bits(), bits)).Masked()
	if locality.OnInternet(p) {
		cn.p = p
	}
	return cn, nil
}

// option is the client subnet option sent for the client (nil: none).
func (cn *clientNet) option() []byte {
	if !cn.p.IsValid() {
		return nil
	}
	return m.ClientSubnet(cn.p)
}

// answer is the option for the client's response, with scope (RFC 7871
// 7.2.2: its own network, and how far the answer holds); nil when its
// query had none.
func (cn *clientNet) answer(scope int) []byte {
	if cn == nil || !cn.echo {
		return nil
	}
	o := m.ClientSubnet(cn.src)
	o[7] = byte(min(scope, cn.src.Bits()))
	return o
}

// flight: clients whose networks differ do not share one fetch.
func (cn *clientNet) flight() string {
	if cn == nil || !cn.p.IsValid() {
		return "\xfe"
	}
	return "\xfe" + string(cn.p.Addr().AsSlice()) + string([]byte{byte(cn.p.Bits())})
}

func zeroKey(key string) string  { return "\xffz" + key }
func indexKey(key string) string { return "\xffi" + key }

func scopedKey(key string, p netip.Prefix) string {
	a := p.Addr().AsSlice()
	return "\xffs" + string([]byte{byte(p.Bits()), byte(len(a))}) + string(a) + key
}

// subnetSlot reports whether a cache key is one of a client network's own
// (scoped, without a network, or an index): never saved to disk.
func subnetSlot(key string) bool { return len(key) > 0 && key[0] == 0xff }

// scopeOf returns how far an answer to a query with the client's network
// holds (RFC 7871 7.3.1): the scope in the response's client subnet option,
// at most the length asked; 0, for everyone, when there is no option. An
// option for another network than the one asked does not match: the
// answer is then taken as for the network asked, the narrowest it can be.
func scopeOf(resp []byte, asked netip.Prefix) int {
	p, scope, ok, err := m.ClientSubnetScope(resp)
	switch {
	case err != nil:
		return asked.Bits()
	case !ok:
		return 0
	case p != asked:
		return asked.Bits()
	}
	return min(scope, asked.Bits())
}

// candidates are the keys an answer for the client may be under, the most
// specific first.
func (c *cache) candidates(key string, cn *clientNet) []string {
	if !cn.p.IsValid() {
		return []string{key, zeroKey(key)}
	}
	var out []string
	if idx := c.get(indexKey(key)); idx != nil && idx.scopes != nil {
		set := idx.scopes[0]
		if cn.p.Addr().Is6() {
			set = idx.scopes[1]
		}
		for b := cn.p.Bits(); b >= 1; b-- {
			if set&(1<<(b-1)) != 0 {
				out = append(out, scopedKey(key, netip.PrefixFrom(cn.p.Addr(), b).Masked()))
			}
		}
	}
	return append(out, key)
}

// lookup returns the cached answer for the client, and the key it is
// under: the first fresh answer of its candidates; else the first that can
// be served stale (within serveStale of its expiry); else a failure still
// fresh; else the first entry there is.
//
// A failure kept for the client's network must not come before an answer
// for a wider one: through 2.2.3 it did, so after one upstream hiccup the
// client got SERVFAIL where the answer would have been served stale, and
// the expired failure kept coming first, which turned serving stale off
// for that network and name (RFC 8767: an answer served stale is better
// than an error).
func (c *cache) lookup(key string, cn *clientNet, now time.Time, s *Settings) (*entry, string) {
	if cn == nil {
		e := c.get(key)
		if !e.usableBy(s) {
			return nil, key
		}
		return e, key
	}
	var stale, failed, first *entry
	skey, fkey, firstKey := key, key, key
	for _, k := range c.candidates(key, cn) {
		e := c.get(k)
		if !e.usableBy(s) {
			continue
		}
		fresh := now.Before(e.expire)
		switch {
		case fresh && !e.failure:
			return e, k
		case fresh:
			if failed == nil {
				failed, fkey = e, k
			}
		case !e.failure && stale == nil && now.Before(e.expire.Add(s.ServeStale)):
			stale, skey = e, k
		}
		if first == nil {
			first, firstKey = e, k
		}
	}
	switch {
	case stale != nil:
		return stale, skey
	case failed != nil:
		return failed, fkey
	}
	return first, firstKey
}

// slotFor returns the key an answer fetched for the client is kept under,
// given its scope, and notes a scope in the name's index.
func (c *cache) slotFor(key string, cn *clientNet, scope int, expire time.Time, gen uint64) string {
	switch {
	case !cn.p.IsValid():
		return zeroKey(key)
	case scope == 0:
		return key
	}
	p := netip.PrefixFrom(cn.p.Addr(), scope).Masked()
	c.addScope(key, scope, p.Addr().Is6(), expire, gen)
	return scopedKey(key, p)
}

// addScope notes in key's index that it has answers of a scope. Entries
// are not changed once stored: a new index replaces the old one, living
// as long as the longest-lived answer it leads to. (Two at once may lose a
// scope: its answers are then not found, and asked again.)
func (c *cache) addScope(key string, bits int, v6 bool, expire time.Time, gen uint64) {
	ik := indexKey(key)
	n := &entry{scopes: new([2]uint64), expire: expire, cacheable: true}
	if old := c.get(ik); old != nil && old.scopes != nil {
		*n.scopes = *old.scopes
		if old.expire.After(expire) {
			n.expire = old.expire
		}
	}
	i := 0
	if v6 {
		i = 1
	}
	n.scopes[i] |= 1 << (bits - 1)
	c.set(ik, n, gen)
}
