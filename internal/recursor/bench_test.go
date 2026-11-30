package recursor

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// BenchmarkResolveNew resolves a name never asked before under a zone whose
// servers are already known: the work done for most cache misses.
func BenchmarkResolveNew(b *testing.B) {
	for _, v := range []struct{ min, cookies bool }{{false, false}, {true, false}, {false, true}} {
		b.Run(fmt.Sprintf("minimize=%v/cookies=%v", v.min, v.cookies), func(b *testing.B) {
			n := world()
			r := newTest(&testing.T{}, n, v.min)
			c := *r.cfg.Load()
			c.Cookies = v.cookies
			r.SetConfig(c)
			ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
			defer cancel()
			warm := buildQuery(1, dotted("www.example.com"), 1, true, nil)
			warm[2] |= 1
			if _, err := r.Exchange(ctx, warm); err != nil {
				b.Fatal(err)
			}
			before := n.servers[exA].queries.Load() + n.servers[ex2A].queries.Load()
			b.ReportAllocs()
			b.ResetTimer()
			for i := range b.N {
				q := buildQuery(uint16(i), dotted(fmt.Sprintf("u%d.example.com", i)), 1, true, nil)
				q[2] |= 1
				if _, err := r.Exchange(ctx, q); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			if sent := n.servers[exA].queries.Load() + n.servers[ex2A].queries.Load() - before; sent < int64(b.N) {
				b.Fatalf("%d queries to the zone's servers for %d names", sent, b.N)
			}
		})
	}
}

// BenchmarkExchangeCached: a question the recursor answers from its own
// cache, the most common case; the lookup statistics must cost nothing
// noticeable here.
func BenchmarkExchangeCached(b *testing.B) {
	n := world()
	r := newTest(&testing.T{}, n, false)
	q := buildQuery(1, dotted("www.example.com"), 1, true, nil)
	q[2] |= 1
	if _, err := r.Exchange(context.Background(), q); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := r.Exchange(context.Background(), q); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkExchangeLocality is BenchmarkExchangeCached with private
// locality on, for a client of an exit: a name the same everywhere, and one
// whose answers vary (each view's kept from a fork).
func BenchmarkExchangeLocality(b *testing.B) {
	for _, name := range []string{"www.example.com", "site.example.com"} {
		b.Run(name, func(b *testing.B) {
			g := locNet()
			r := newGeo(&testing.T{}, g, nil)
			mark(r, "cdn.net")
			q := buildQuery(1, dotted(name), 1, true, nil)
			q[2] |= 1
			if _, err := r.Exchange(viewCtx(context.Background(), r, 1), q); err != nil {
				b.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond) // (the fork's other views done and kept)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := r.Exchange(viewCtx(context.Background(), r, 1), q); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
