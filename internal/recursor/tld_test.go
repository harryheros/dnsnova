package recursor

import (
	"bytes"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
)

// After a restart the way to the top-level domains is still known: the
// root is not asked, and names validate as before.
func TestTLDsAcrossARestart(t *testing.T) {
	r, n := newSignedTest(t)
	askDO(t, r, "www.ed.com.", m.TypeA)
	root := &delegation{}
	for i, a := range n.roots {
		root.ns = append(root.ns, nsHost{name: dotted(string(rune('a'+i)) + ".root-servers.net."), addrs: []netip.Addr{a}})
	}
	r.storeDeleg(r.epoch.Load(), root, 86400) // (the fixture's root gives no addresses with its name servers)
	var file bytes.Buffer
	if k, err := r.SaveTLDs(&file); err != nil || k != 2 { // the root and com
		t.Fatalf("saved %d: %v", k, err)
	}
	if bytes.Contains(file.Bytes(), []byte(dotted("ed.com."))) || bytes.Contains(file.Bytes(), []byte("\x02ed")) {
		t.Fatal("a name below a top-level domain was saved")
	}
	r2, _ := newSignedTest(t)
	l := online(r2)
	if k, err := r2.LoadTLDs(bytes.NewReader(file.Bytes())); err != nil || k != 2 {
		t.Fatalf("loaded %d: %v", k, err)
	}
	if msg := askDO(t, r2, "www.example.com.", m.TypeA); msg.flags&m.FlagAD == 0 || len(msg.answer) == 0 {
		t.Fatal("not validated")
	}
	for _, q := range l.questions() {
		if strings.HasSuffix(q, " . NS") || strings.HasSuffix(q, " com. A") {
			t.Errorf("asked again: %s", q)
		}
	}
	// what was learned from one root is not used with another
	r3, _ := newSignedTest(t)
	c := *r3.cfg.Load()
	c.RootHints = []netip.Addr{netip.MustParseAddr("127.9.9.9")}
	r3.SetConfig(c)
	if k, err := r3.LoadTLDs(bytes.NewReader(file.Bytes())); err != nil || k != 0 {
		t.Fatalf("another root: %d, %v", k, err)
	}
	// nor once it is out of date
	r4, _ := newSignedTest(t)
	r4.now = func() time.Time { return n.f.now.Add(25 * time.Hour) }
	if k, err := r4.LoadTLDs(bytes.NewReader(file.Bytes())); err != nil || k != 0 {
		t.Fatalf("a day later: %d, %v", k, err)
	}
	bad := bytes.Clone(file.Bytes())
	bad[30] ^= 1
	if _, err := r4.LoadTLDs(bytes.NewReader(bad)); err != ErrTLDFile {
		t.Fatalf("damaged: %v", err)
	}
}

func FuzzLoadTLDs(f *testing.F) {
	n := world()
	r := newTest(&testing.T{}, n, true)
	r.storeDeleg(r.epoch.Load(), &delegation{zone: dotted("com."), ns: []nsHost{{name: dotted("ns.com."), addrs: []netip.Addr{comA}}}, signed: true}, 3600)
	var b bytes.Buffer
	r.SaveTLDs(&b)
	f.Add(b.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		r := newTest(&testing.T{}, n, true)
		r.LoadTLDs(bytes.NewReader(data))
		r.delegs.each(func(zone string, d *delegation, _ time.Time) {
			if labelCount(zone) > 1 || len(d.ns) == 0 {
				t.Fatalf("%q: %+v", zone, d)
			}
		})
	})
}

// A top-level domain in use is asked for again before it is forgotten, in
// the background and once.
func TestTLDIsRenewedBeforeItIsForgotten(t *testing.T) {
	n := world()
	r := newTest(t, n, true)
	var later atomic.Int64
	start := time.Now()
	r.now = func() time.Time { return start.Add(time.Duration(later.Load())) }
	com := dotted("com.")
	r.storeDeleg(r.epoch.Load(), &delegation{zone: com, ns: []nsHost{{name: dotted("ns.com."), addrs: []netip.Addr{comA}}}}, 86400)
	ask(t, r, "www.example.com.", m.TypeA)
	if q := n.servers[rootA].queries.Load(); q != 0 {
		t.Fatalf("%d questions to the root", q)
	}
	later.Store(int64(23 * time.Hour))
	for range 5 {
		r.sets.clear()
		r.delegs.set(dotted("example.com."), nil, time.Time{})
		ask(t, r, "www.example.com.", m.TypeA)
	}
	waitFor(t, "com to be renewed", func() bool {
		_, exp, ok := r.delegs.get(com)
		return ok && exp.After(start.Add(23*time.Hour+4*time.Minute)) && !r.renewing.Load()
	})
	if _, ok := n.servers[rootA].seen.Load("www.example.com."); ok {
		t.Fatal("the root saw the whole name")
	}
}
