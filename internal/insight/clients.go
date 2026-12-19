package insight

import (
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxTrackedClients   = 1024
	maxBlockedPerClient = 64
	topBlockedPerClient = 10
)

// ClientSummary is one client's in-memory DNS query and privacy-blocking
// summary (private mode only, never written to disk).
type ClientSummary struct {
	Client       string    `json:"client"`
	Group        string    `json:"group,omitempty"`
	Queries      uint64    `json:"queries"`
	Blocked      uint64    `json:"blocked"`
	BlockedCNAME uint64    `json:"blocked_cname"`
	BlockedGroup uint64    `json:"blocked_group"`
	TopBlocked   []Entry   `json:"top_blocked,omitempty"`
	LastSeen     time.Time `json:"last_seen"`
}

type clientRec struct {
	group        string
	queries      uint64
	blocked      uint64
	blockedCNAME uint64
	blockedGroup uint64
	domains      map[string]uint64
	lastSeen     time.Time
}

// ClientStats keeps bounded in-memory per-client counters for private servers
// when stats.per_client is enabled. Turning it off clears all entries at once.
type ClientStats struct {
	on atomic.Bool
	mu sync.Mutex
	m  map[netip.Addr]*clientRec
}

// NewClientStats returns a disabled ClientStats tracker.
func NewClientStats() *ClientStats {
	return &ClientStats{m: map[netip.Addr]*clientRec{}}
}

// On reports whether per-client statistics are active.
func (c *ClientStats) On() bool { return c != nil && c.on.Load() }

// SetOn enables or disables per-client tracking. Turning it off discards every
// stored client immediately.
func (c *ClientStats) SetOn(on bool) {
	if !on {
		c.on.Store(false)
		c.mu.Lock()
		c.m = map[netip.Addr]*clientRec{}
		c.mu.Unlock()
		return
	}
	c.on.Store(true)
}

// Reset forgets every tracked client.
func (c *ClientStats) Reset() {
	c.mu.Lock()
	c.m = map[netip.Addr]*clientRec{}
	c.mu.Unlock()
}

// Record counts one answered query for ip.
func (c *ClientStats) Record(ip netip.Addr, group, domain string, blocked, byCNAME, byGroup bool, now time.Time) {
	if !c.On() || !ip.IsValid() {
		return
	}
	ip = ip.Unmap()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on.Load() {
		return
	}
	r := c.m[ip]
	if r == nil {
		if len(c.m) >= maxTrackedClients {
			// Evict the oldest quiet client so active devices stay tracked.
			var oldestIP netip.Addr
			var oldestTime time.Time
			for k, v := range c.m {
				if oldestTime.IsZero() || v.lastSeen.Before(oldestTime) {
					oldestIP, oldestTime = k, v.lastSeen
				}
			}
			if oldestIP.IsValid() {
				delete(c.m, oldestIP)
			}
		}
		r = &clientRec{domains: map[string]uint64{}}
		c.m[ip] = r
	}
	if group != "" {
		r.group = group
	}
	r.queries++
	r.lastSeen = now
	if blocked {
		r.blocked++
		if byCNAME {
			r.blockedCNAME++
		}
		if byGroup {
			r.blockedGroup++
		}
		if domain != "" {
			if _, exists := r.domains[domain]; exists || len(r.domains) < maxBlockedPerClient {
				r.domains[domain]++
			}
		}
	}
}

// Snapshot returns up to limit clients ordered by blocked count descending,
// then query count descending.
func (c *ClientStats) Snapshot(limit int) []ClientSummary {
	if !c.On() {
		return []ClientSummary{}
	}
	if limit <= 0 || limit > maxTrackedClients {
		limit = 200
	}
	c.mu.Lock()
	out := make([]ClientSummary, 0, len(c.m))
	for ip, r := range c.m {
		var top []Entry
		if len(r.domains) > 0 {
			top = make([]Entry, 0, len(r.domains))
			for name, n := range r.domains {
				top = append(top, Entry{Name: name, Count: n})
			}
			sort.Slice(top, func(i, j int) bool {
				if top[i].Count != top[j].Count {
					return top[i].Count > top[j].Count
				}
				return top[i].Name < top[j].Name
			})
			if len(top) > topBlockedPerClient {
				top = top[:topBlockedPerClient]
			}
		}
		out = append(out, ClientSummary{
			Client:       ip.String(),
			Group:        r.group,
			Queries:      r.queries,
			Blocked:      r.blocked,
			BlockedCNAME: r.blockedCNAME,
			BlockedGroup: r.blockedGroup,
			TopBlocked:   top,
			LastSeen:     r.lastSeen,
		})
	}
	c.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Blocked != out[j].Blocked {
			return out[i].Blocked > out[j].Blocked
		}
		if out[i].Queries != out[j].Queries {
			return out[i].Queries > out[j].Queries
		}
		return out[i].Client < out[j].Client
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
