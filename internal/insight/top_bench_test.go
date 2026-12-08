package insight

import (
	"net/netip"
	"strconv"
	"testing"
	"time"
)

// BenchmarkTopAdd is the cost on the query path of counting a name for a
// domain list, as a public server (a sketch bit per network) and as a
// private one, from several clients.
func BenchmarkTopAdd(b *testing.B) {
	names := make([]string, 512)
	for i := range names {
		names[i] = "d" + strconv.Itoa(i) + ".example"
	}
	ips := make([]netip.Addr, 16)
	for i := range ips {
		ips[i] = netip.AddrFrom4([4]byte{192, 168, 1, byte(i + 1)})
	}
	for _, private := range []bool{false, true} {
		name := "public"
		if private {
			name = "private"
		}
		b.Run(name, func(b *testing.B) {
			top := NewTop(true, 24, time.Now())
			top.SetPrivate(private)
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				top.Add(names[i%len(names)], ips[i%len(ips)])
				i++
			}
		})
	}
}
