package insight

import (
	"net/netip"
	"testing"
	"time"
)

func TestClientStatsLifecycle(t *testing.T) {
	cs := NewClientStats()
	now := time.Now()
	ip1 := netip.MustParseAddr("192.168.1.50")
	ip2 := netip.MustParseAddr("192.168.1.60")

	// Disabled by default: records nothing.
	cs.Record(ip1, "lan", "tracker.example", true, true, false, now)
	if got := cs.Snapshot(10); len(got) != 0 {
		t.Fatalf("expected empty snapshot while disabled, got %+v", got)
	}

	cs.SetOn(true)
	cs.Record(ip1, "lan", "example.com", false, false, false, now)
	cs.Record(ip1, "lan", "tracker.example", true, true, false, now.Add(time.Second))
	cs.Record(ip2, "guest", "ads.example", true, false, true, now.Add(2*time.Second))
	cs.Record(ip2, "guest", "ads.example", true, false, false, now.Add(3*time.Second))

	snap := cs.Snapshot(10)
	if len(snap) != 2 {
		t.Fatalf("expected 2 clients, got %d", len(snap))
	}
	// ip2 has 2 blocked queries so it ranks first.
	if snap[0].Client != "192.168.1.60" || snap[0].Blocked != 2 || snap[0].BlockedGroup != 1 {
		t.Errorf("unexpected top client: %+v", snap[0])
	}
	if snap[1].Client != "192.168.1.50" || snap[1].Blocked != 1 || snap[1].BlockedCNAME != 1 || snap[1].Queries != 2 {
		t.Errorf("unexpected second client: %+v", snap[1])
	}
	if len(snap[0].TopBlocked) != 1 || snap[0].TopBlocked[0].Name != "ads.example" || snap[0].TopBlocked[0].Count != 2 {
		t.Errorf("unexpected top_blocked: %+v", snap[0].TopBlocked)
	}

	// Turning off clears memory immediately.
	cs.SetOn(false)
	cs.SetOn(true)
	if got := cs.Snapshot(10); len(got) != 0 {
		t.Fatalf("expected cleared snapshot after toggle off/on, got %+v", got)
	}

	// Removing a client from a group clears its group label on the next query.
	cs.Record(ip1, "kids", "example.com", false, false, false, now)
	cs.Record(ip1, "", "example.com", false, false, false, now.Add(time.Second))
	if snap := cs.Snapshot(10); len(snap) != 1 || snap[0].Group != "" {
		t.Errorf("expected cleared client group, got %+v", snap)
	}
}
