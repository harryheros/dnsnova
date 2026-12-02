package server

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/harryheros/dnsnova/internal/dnstest"
)

// TestQUICStreamsInFlight checks how many queries one DoQ or HTTP/3
// connection may have open at once. Up to 2.2.3 it was limits.tcp_pipeline
// (16), against 250 for DoH over HTTP/2.
func TestQUICStreamsInFlight(t *testing.T) {
	q := startQUIC(t, "")
	doq, h3 := q.QUICEndpoints()
	for _, ep := range []struct{ addr, alpn string }{{doq[0], "doq"}, {h3[0], "h3"}} {
		c, err := dialQUIC(ep.addr, clientTLS(q.pool, ep.alpn))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for ; n < quicStreams; n++ {
			if _, err := c.OpenStream(); err != nil {
				break
			}
		}
		c.CloseWithError(0, "")
		if n != quicStreams {
			t.Errorf("%s: %d streams in flight, want %d", ep.alpn, n, quicStreams)
		}
	}
}

// slowPath relays UDP between one client and target, each way after d.
func slowPath(t *testing.T, target string, d time.Duration) string {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ta, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	up, err := net.DialUDP("udp", nil, ta)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var client *net.UDPAddr
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, err := pc.ReadFromUDP(b)
			if err != nil {
				return
			}
			mu.Lock()
			client = a
			mu.Unlock()
			pkt := bytes.Clone(b[:n])
			time.AfterFunc(d, func() { up.Write(pkt) })
		}
	}()
	go func() {
		b := make([]byte, 65535)
		for {
			n, err := up.Read(b)
			if err != nil {
				return
			}
			pkt := bytes.Clone(b[:n])
			mu.Lock()
			c := client
			mu.Unlock()
			time.AfterFunc(d, func() { pc.WriteToUDP(pkt, c) })
		}
	}()
	t.Cleanup(func() { pc.Close(); up.Close() })
	return pc.LocalAddr().String()
}

// TestHTTP3BurstOverSlowPath sends 100 cached queries at once over one
// HTTP/3 connection with a 200 ms round trip, as a browser does when it
// opens a page. With 16 streams the client learned of each freed stream a
// round trip later: the last answer took about 2.5 seconds, past the
// timeout of many clients, though the server answered each in microseconds.
func TestHTTP3BurstOverSlowPath(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	q := startQUIC(t, "")
	_, h3 := q.QUICEndpoints()
	addr := slowPath(t, h3[0], 100*time.Millisecond)
	tr := &http3.Transport{TLSClientConfig: &tls.Config{ServerName: "dns.test", RootCAs: q.pool}}
	defer tr.Close()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	ask := func() error {
		resp, err := client.Post("https://"+addr+"/dns-query", "application/dns-message",
			bytes.NewReader(dnstest.Query(0, "burst.test", 1, false, false)))
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, err = io.ReadAll(resp.Body)
		return err
	}
	if err := ask(); err != nil { // the connection and the cache
		t.Fatal(err)
	}
	start := time.Now()
	errs := make(chan error, 100)
	for range 100 {
		go func() { errs <- ask() }()
	}
	for range 100 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	took := time.Since(start)
	t.Logf("100 queries over a 200 ms round trip: %v", took.Round(10*time.Millisecond))
	if took > 1200*time.Millisecond {
		t.Fatalf("100 queries took %v over a 200 ms round trip", took.Round(10*time.Millisecond))
	}
}
