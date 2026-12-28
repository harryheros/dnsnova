package guard

import (
	"net/netip"
	"testing"
)

func TestScopedAccess(t *testing.T) {
	client := netip.MustParseAddr("fe80::2%br0")
	for _, tc := range []struct {
		prefix     string
		deny, want bool
	}{
		{"fe80::/10", false, true},
		{"::/0", false, true},
		{"fd00::/8", false, false},
		{"fe80::/10", true, false},
	} {
		acl := ACL{netip.MustParsePrefix(tc.prefix)}
		if got := acl.Contains(client); got != (tc.prefix == "fe80::/10" || tc.prefix == "::/0") {
			t.Errorf("ACL(%s).Contains(%s) = %v", tc.prefix, client, got)
		}
		l := Limits{Private: true, Allow: acl}
		if tc.deny {
			l.Private = false
			l.Deny = acl
		}
		g := New(l)
		if g.Permitted(client) != tc.want || (g.Admit(client) == Allow) != tc.want {
			t.Errorf("%+v: TCP or UDP decision incorrect", tc)
		}
	}

	// Link-local ClientKey is per device (/128) preserving zone; NetworkKey is
	// per interface (fe80::%zone).
	c1 := netip.MustParseAddr("fe80::2%br0")
	c2 := netip.MustParseAddr("fe80::3%br0")
	c3 := netip.MustParseAddr("fe80::2%br1")
	if got := ClientKey(c1); got != c1 {
		t.Fatalf("ClientKey(%s) = %s, want %s", c1, got, c1)
	}
	if ClientKey(c1) == ClientKey(c2) {
		t.Fatalf("distinct link-local devices on same interface collided: %s", ClientKey(c1))
	}
	if ClientKey(c1) == ClientKey(c3) {
		t.Fatalf("link-local devices on different interfaces collided: %s", ClientKey(c1))
	}
	if got, want := NetworkKey(c1), netip.MustParseAddr("fe80::%br0"); got != want {
		t.Fatalf("NetworkKey(%s) = %s, want %s", c1, got, want)
	}
	if NetworkKey(c1) != NetworkKey(c2) {
		t.Fatalf("same-interface link-local NetworkKeys differ: %s vs %s", NetworkKey(c1), NetworkKey(c2))
	}
	if NetworkKey(c1) == NetworkKey(c3) {
		t.Fatalf("different-interface link-local NetworkKeys collided: %s", NetworkKey(c1))
	}

	// Verify per-device and per-interface rate-limit isolation end-to-end.
	g := New(Limits{
		Private:      true,
		Allow:        ACL{netip.MustParsePrefix("fe80::/10")},
		ClientQPS:    1,
		ClientBurst:  1,
		NetworkQPS:   2,
		NetworkBurst: 2,
	})
	if v := g.Admit(c1); v != Allow {
		t.Fatalf("c1 first: %v", v)
	}
	if v := g.Admit(c1); v != DenyClient {
		t.Fatalf("c1 second: %v, want DenyClient", v)
	}
	// Second device on same interface has its own client bucket.
	if v := g.Admit(c2); v != Allow {
		t.Fatalf("c2 first: %v, want Allow", v)
	}
	// Third device on same interface hits the per-interface network bucket.
	c4 := netip.MustParseAddr("fe80::4%br0")
	if v := g.Admit(c4); v != DenyNetwork {
		t.Fatalf("c4 on br0: %v, want DenyNetwork", v)
	}
	// Device on a different interface has its own network bucket.
	if v := g.Admit(c3); v != Allow {
		t.Fatalf("c3 on br1: %v, want Allow", v)
	}
}
