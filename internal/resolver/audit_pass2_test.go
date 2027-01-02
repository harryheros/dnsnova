package resolver

import (
	"net/netip"
	"testing"
)

// TestGlobalLimiterNoOverlapOnShrink verifies D11: shrinking the global
// upstream concurrency cap shares one persistent counter so old and new slots
// cannot overlap above the active cap.
func TestGlobalLimiterNoOverlapOnShrink(t *testing.T) {
	var g globalLimiter
	g.setLimit(5)
	var releases []func()
	for i := 0; i < 3; i++ {
		rel, ok := g.acquire()
		if !ok {
			t.Fatalf("acquire %d failed", i)
		}
		releases = append(releases, rel)
	}
	// Shrink limit to 2 while 3 are already in flight: no new slot may be admitted.
	g.setLimit(2)
	if _, ok := g.acquire(); ok {
		t.Fatal("admitted new fetch despite 3 holders exceeding shrunk limit 2")
	}
	// Releasing 1 brings inFlight to 2 (still at cap 2).
	releases[0]()
	if _, ok := g.acquire(); ok {
		t.Fatal("admitted new fetch at cap 2")
	}
	// Releasing a second brings inFlight to 1: now 1 slot opens.
	releases[1]()
	relNew, ok := g.acquire()
	if !ok {
		t.Fatal("expected 1 slot after dropping below shrunk cap")
	}
	relNew()
	releases[2]()

	// Unlimited -> limited transition: old unlimited release must not decrement counted slots.
	g.setLimit(0)
	oldRel, ok := g.acquire()
	if !ok {
		t.Fatal("unlimited acquire failed")
	}
	g.setLimit(1)
	countedRel, ok := g.acquire()
	if !ok {
		t.Fatal("counted acquire failed")
	}
	oldRel()
	if _, ok := g.acquire(); ok {
		t.Fatal("unlimited release freed a counted global slot")
	}
	countedRel()
}

// TestGroupsBatchSortPreservesOrder verifies D15: AddUnsorted + Sort produces
// narrowest-first ordering while preserving insertion order for equal lengths.
func TestGroupsBatchSortPreservesOrder(t *testing.T) {
	gWide := &Group{Name: "wide"}
	gMid1 := &Group{Name: "mid1"}
	gMid2 := &Group{Name: "mid2"}
	gNarrow := &Group{Name: "narrow"}

	gs := NewGroups()
	gs.AddUnsorted(netip.MustParsePrefix("10.0.0.0/8"), gWide)
	gs.AddUnsorted(netip.MustParsePrefix("10.1.0.0/16"), gMid1)
	gs.AddUnsorted(netip.MustParsePrefix("10.1.0.0/16"), gMid2)
	gs.AddUnsorted(netip.MustParsePrefix("10.1.2.0/24"), gNarrow)
	gs.Sort()

	if got := gs.find(netip.MustParseAddr("10.1.2.9")); got != gNarrow {
		t.Fatalf("expected narrow, got %v", got)
	}
	if got := gs.find(netip.MustParseAddr("10.1.9.9")); got != gMid1 {
		t.Fatalf("expected mid1 (stable order for equal /16), got %v", got)
	}
	if got := gs.find(netip.MustParseAddr("10.9.9.9")); got != gWide {
		t.Fatalf("expected wide, got %v", got)
	}
}
