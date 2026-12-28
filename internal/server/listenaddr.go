package server

import (
	"net"
	"net/netip"
	"strconv"

	"github.com/harryheros/dnsnova/internal/config"
)

// hostAddrs lists this machine's addresses; a variable for tests.
var hostAddrs = func() []netip.Addr {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap().WithZone(""))
		}
	}
	return out
}

// dnsListen is every address DNS is served on (plain, DoT, DoQ, DoH).
func dnsListen(c *config.Config) []string {
	out := append([]string{}, plainListen(c)...)
	out = append(out, c.DoT.Listen...)
	out = append(out, c.DoQ.Listen...)
	out = append(out, c.DoH.HTTPSListen...)
	if c.DoH.Listen != "" {
		out = append(out, c.DoH.Listen)
	}
	return out
}

// missingListen returns the DNS listen addresses of c that name an IP this
// machine does not have, leaving out those already in prev. They are bound
// anyway (freeBind) and answered once the address is up.
func missingListen(c, prev *config.Config) []string {
	had := map[string]bool{}
	if prev != nil {
		for _, a := range dnsListen(prev) {
			had[a] = true
		}
	}
	have := map[netip.Addr]bool{}
	var out []string
	seen := map[string]bool{}
	for _, a := range dnsListen(c) {
		if had[a] || seen[a] {
			continue
		}
		seen[a] = true
		host, _, err := net.SplitHostPort(a)
		if err != nil || host == "" {
			continue
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || ip.IsUnspecified() || ip.IsLoopback() {
			continue
		}
		if len(have) == 0 {
			for _, h := range hostAddrs() {
				have[h] = true
			}
		}
		if !have[ip.Unmap().WithZone("")] {
			out = append(out, a)
		}
	}
	return out
}

// ifaceIndexByName looks up a network interface's current index (0 when not
// found); a variable for tests.
var ifaceIndexByName = func(name string) int {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return 0
	}
	return ifi.Index
}

// resolveListenAddr resolves a scoped IPv6 listen address's interface name
// directly via ifaceIndexByName (bypassing Go's 60-second net.zoneCache) and
// returns the numeric-zone bind address (e.g. "[fe80::1%12]:53"), the original
// zone name, and the current interface index. Non-scoped addresses are returned
// unchanged with ("", 0).
func resolveListenAddr(addr string) (bindAddr, zone string, ifIndex int) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return addr, "", 0
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() == "" {
		return addr, "", 0
	}
	zone = ip.Zone()
	if n, err := strconv.Atoi(zone); err == nil && n > 0 {
		return addr, zone, n
	}
	ifIndex = ifaceIndexByName(zone)
	if ifIndex > 0 {
		bindAddr = net.JoinHostPort(ip.WithZone(strconv.Itoa(ifIndex)).String(), port)
		return bindAddr, zone, ifIndex
	}
	return addr, zone, 0
}

// withPort replaces the port in addr while preserving the host verbatim
// (including a numeric IPv6 zone such as "%12").
func withPort(addr string, port int) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// listenZone returns the interface name and current index for a scoped IPv6
// listen address (such as "[fe80::1%br0]:53"), or ("", 0) otherwise.
func listenZone(addr string) (string, int) {
	_, zone, ifIndex := resolveListenAddr(addr)
	return zone, ifIndex
}

// zoneStale reports whether a scoped IPv6 listener bound at boundIdx is out
// of date because its interface was recreated with a new index.
func zoneStale(zone string, boundIdx int) bool {
	if zone == "" {
		return false
	}
	cur := ifaceIndexByName(zone)
	return cur > 0 && cur != boundIdx
}
