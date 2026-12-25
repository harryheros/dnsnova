package recursor

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
)

// TestSoak: many clients at once on a bad network (answers late, lost, or
// from servers that go away and come back), zones without glue, zones that
// need each other's servers, long names, names that do not exist. Nothing
// hangs, nothing is left behind, and right answers stay right.
// DNSNOVA_SOAK_SECONDS makes it longer.
func TestSoak(t *testing.T) {
	d := 3 * time.Second
	if s := os.Getenv("DNSNOVA_SOAK_SECONDS"); s != "" {
		d, _ = time.ParseDuration(s + "s")
	}
	// far more than the timeouts of a zone that is down add up to (about 5
	// seconds on a busy machine): who waits this long waits for nothing
	const patience = 30 * time.Second
	n := hosting()
	var down atomic.Bool
	r := newTest(t, n, true)
	send := r.send
	r.send = func(ctx context.Context, a netip.AddrPort, q []byte, tcp bool) ([]byte, error) {
		x := rand.IntN(100)
		if x < 4 || down.Load() && a.Addr() == bankA {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		select {
		case <-time.After(time.Duration(x) * 100 * time.Microsecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return send(ctx, a, q, tcp)
	}
	before := runtime.NumGoroutine()
	stop := time.Now().Add(d)
	var wg sync.WaitGroup
	var asked, answered, slow atomic.Int64
	right := map[string]string{"www.example.com.": "198.51.100.1", "a.b.c.example.com.": "198.51.100.9", "www.shop.com.": "198.51.100.7", "out.example.com.": "203.0.113.1", "www.bank.com.": "203.0.113.1"}
	names := []string{"www.example.com.", "a.b.c.example.com.", "www.shop.com.", "out.example.com.", "www.bank.com.", "www.knot1.com.", "www.knot2.com.", "a.knot1.com.", "nope.example.com.", "loop1.example.com."}
	for range 60 {
		wg.Go(func() {
			for time.Now().Before(stop) {
				name := names[rand.IntN(len(names))]
				if rand.IntN(4) == 0 {
					name = fmt.Sprintf("u%d.%s", rand.IntN(1000), name)
				}
				ctx, cancel := context.WithTimeout(context.Background(), patience)
				q := buildQuery(7, dotted(name), m.TypeA, true, nil)
				q[2] |= 1
				start := time.Now()
				resp, err := r.Exchange(ctx, q)
				cancel()
				if time.Since(start) > patience-100*time.Millisecond {
					slow.Add(1)
				}
				asked.Add(1)
				if err != nil {
					continue
				}
				answered.Add(1)
				msg, err := parseMessage(resp)
				if want := right[name]; err != nil || want != "" && msg.rcode == m.RcodeNoError && (len(addrs(msg)) != 1 || addrs(msg)[0] != want) {
					t.Errorf("%s: %v %v", name, addrs(msg), err)
				}
			}
		})
	}
	wg.Go(func() {
		for time.Now().Before(stop) {
			time.Sleep(200 * time.Millisecond)
			down.Store(!down.Load())
			switch rand.IntN(3) {
			case 0:
				r.ClearCache()
			case 1:
				r.sets.clear()
			case 2:
				r.delegs.clear()
			}
		}
	})
	wg.Wait()
	t.Logf("%d lookups, %d answered, %d took their whole time, %d questions", asked.Load(), answered.Load(), slow.Load(), r.Stats.Queries.Load())
	// (No share of the lookups: those of a silent zone fail at once, so the
	// clients ask for it all the more often.)
	if answered.Load() < 60 || slow.Load() > 0 {
		t.Errorf("%d lookups, %d answered, %d took their whole time", asked.Load(), answered.Load(), slow.Load())
	}
	waitUpTo(t, 8*time.Second, "the goroutines to end", func() bool { return runtime.NumGoroutine() <= before+2 })
	r.fl.mu.Lock()
	defer r.fl.mu.Unlock()
	if len(r.fl.m)+len(r.fl.waits)+len(r.fl.helpers) != 0 {
		t.Errorf("left behind: %d lookups, %d waiting, %d with helpers", len(r.fl.m), len(r.fl.waits), len(r.fl.helpers))
	}
}
