package insight

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// A device's most blocked domain stays in its list even after it has asked
// for many other blocked domains once each.
func TestClientTopBlockedKeepsFrequent(t *testing.T) {
	c := NewClientStats()
	c.SetOn(true)
	ip := netip.MustParseAddr("192.168.1.9")
	now := time.Now()
	// The device first asks for more distinct blocked domains than are
	// kept, then mostly for one tracker.
	for i := 0; i < 200; i++ {
		c.Record(ip, "", fmt.Sprintf("once%d.example", i), true, false, false, now)
	}
	for i := 0; i < 50; i++ {
		c.Record(ip, "", "tracker.example", true, false, false, now)
	}
	top := c.Snapshot(1)[0].TopBlocked
	if len(top) == 0 || top[0].Name != "tracker.example" {
		t.Fatalf("top blocked = %+v", top)
	}
}

// When the table is full, the quietest clients go first.
func TestClientEvictionDropsQuietest(t *testing.T) {
	c := NewClientStats()
	c.SetOn(true)
	base := time.Now()
	for i := 0; i < maxTrackedClients; i++ {
		ip := netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})
		c.Record(ip, "", "", false, false, false, base.Add(time.Duration(i)*time.Second))
	}
	busy := netip.AddrFrom4([4]byte{10, 0, 0, 0}) // the oldest, but active now
	c.Record(busy, "", "", false, false, false, base.Add(time.Hour))
	c.Record(netip.MustParseAddr("10.9.9.9"), "", "", false, false, false, base.Add(2*time.Hour))
	got := map[string]bool{}
	for _, s := range c.Snapshot(maxTrackedClients) {
		got[s.Client] = true
	}
	if !got["10.0.0.0"] || !got["10.9.9.9"] || got["10.0.0.1"] {
		t.Fatalf("eviction kept the wrong clients (%d tracked)", len(got))
	}
}
