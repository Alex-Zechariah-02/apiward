// The upstream connection pool and TLS session resumption: connections are
// reused, a request that fails on a reused connection is sent again only
// when it changes no data and no response byte arrived,
// a connection the upstream closed while idle is not used, one it closes as
// a request takes it never hangs the pool, and sessions are resumed only
// within their lifetime and never across a reload.

package forward

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// forwarder returns a function that forwards method /x to u through one
// proxy with pool settings and network n, giving the failure reason (""
// when forwarded).
func forwarder(t *testing.T, n *Network, pool PoolSettings, u policy.Upstream, method string) (*upstreamProxy, func() string) {
	t.Helper()
	proxy, err := NewUpstreamProxy(bounds, pool, func() *Network { return n }, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Close)
	d := destination(t, u, method)
	return proxy, func() string {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(method, "/x", nil)
		if err := proxy.Forward(rec, r.WithContext(Bind(context.Background(), d, ""))); err != nil {
			return FailureReason(err)
		}
		return ""
	}
}

// waitIdle waits until the pool holds want idle connections.
func waitIdle(t *testing.T, p *connPool, want int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		p.mu.Lock()
		n := 0
		for _, list := range p.idle {
			n += len(list)
		}
		p.mu.Unlock()
		if n == want {
			return
		}
	}
	t.Fatalf("the pool never held %d idle connections", want)
}

// An upstream's response header beyond the bound fails the exchange instead
// of being read into memory.
func TestOversizeResponseHeaderFails(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Large", strings.Repeat("a", MaxResponseHeaderBytes))
	}))
	t.Cleanup(s.Close)
	_, send := forwarder(t, closed(), testPool, policy.Upstream{ID: "u", Dial: s.Listener.Addr().String()}, http.MethodGet)
	if reason := send(); reason == "" {
		t.Fatal("a response header over the bound was forwarded")
	}
}

// Two requests share one connection; when the upstream closes it while
// idle, the next request opens a new one instead of failing on it.
func TestPoolReusesLiveConnections(t *testing.T) {
	var conns atomic.Int64
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	s.Start()
	t.Cleanup(s.Close)
	proxy, send := forwarder(t, closed(), testPool, policy.Upstream{ID: "u", Dial: s.Listener.Addr().String()}, http.MethodGet)
	for range 2 {
		if reason := send(); reason != "" {
			t.Fatalf("request: %q", reason)
		}
	}
	if conns.Load() != 1 {
		t.Fatalf("two requests used %d connections, want 1", conns.Load())
	}
	waitIdle(t, proxy.pool, 1)
	s.CloseClientConnections()
	waitIdle(t, proxy.pool, 0)
	if reason := send(); reason != "" || conns.Load() != 2 {
		t.Fatalf("after the upstream closed the idle connection: %q, %d connections", reason, conns.Load())
	}
}

// A request that fails on a reused connection after it was written, before
// any response byte, is reported as maybe delivered and never sent again
// when it may change data; a bodyless GET is sent once more on a new
// connection.
func TestPoolNeverResends(t *testing.T) {
	cases := []struct {
		method, reason     string
		accepted, requests int64
	}{
		{http.MethodPost, "outcome_unknown", 1, 2},
		{http.MethodGet, "", 2, 3},
	}
	for _, tc := range cases {
		t.Run(tc.method, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { listener.Close() })
			var accepted, requests atomic.Int64
			var wg sync.WaitGroup
			wg.Go(func() {
				for {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					accepted.Add(1)
					wg.Go(func() {
						defer conn.Close()
						reader := bufio.NewReader(conn)
						// Answers the first request and closes after reading the second without answering it.
						for i := 0; ; i++ {
							if _, err := http.ReadRequest(reader); err != nil {
								return
							}
							requests.Add(1)
							if i == 1 {
								return
							}
							conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
						}
					})
				}
			})
			proxy, send := forwarder(t, closed(), testPool, policy.Upstream{ID: "u", Dial: listener.Addr().String()}, tc.method)
			if reason := send(); reason != "" {
				t.Fatalf("first request: %q", reason)
			}
			waitIdle(t, proxy.pool, 1)
			if reason := send(); reason != tc.reason {
				t.Fatalf("request failing on a reused connection: %q, want %q", reason, tc.reason)
			}
			listener.Close()
			proxy.Close()
			wg.Wait()
			if accepted.Load() != tc.accepted || requests.Load() != tc.requests {
				t.Fatalf("%d connections and %d requests reached the upstream, want %d and %d", accepted.Load(), requests.Load(), tc.accepted, tc.requests)
			}
		})
	}
}

// age makes every session n holds look d older, so a test does not depend
// on how finely the clock resolves the time between two connections.
func age(n *Network, d time.Duration) {
	for _, cache := range n.sessions {
		cache.mu.Lock()
		for key, s := range cache.entries {
			s.added = s.added.Add(-d)
			cache.entries[key] = s
		}
		cache.mu.Unlock()
	}
}

// A TLS session is resumed on the next connection within its lifetime, but
// not after the lifetime, and not by a reloaded network.
func TestSessionResumption(t *testing.T) {
	dir, ca := t.TempDir(), newIssuer(t)
	_, _, serverPair := ca.leaf(t, dir, "server", false, []net.IP{net.IPv4(127, 0, 0, 1)})
	clientCert, clientKey, _ := ca.leaf(t, dir, "gateway", true, nil)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	resumed := make(chan bool, 4)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		resumed <- r.TLS.DidResume
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{serverPair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	s.StartTLS()
	t.Cleanup(s.Close)
	u := policy.Upstream{ID: "u", URL: "https://" + s.Listener.Addr().String(), TLS: "full"}
	load := func() *Network {
		n, err := LoadNetwork(false, []ProfileSettings{{ID: "full", CAFile: ca.file(t, dir), ClientCertificateFile: clientCert, ClientKeyFile: clientKey}}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	noPool := PoolSettings{}
	for _, step := range []struct {
		name string
		aged time.Duration // added to each session's age after every connection
		want []bool
	}{
		{"within the lifetime", time.Minute, []bool{false, true}},
		{"after the lifetime", time.Hour, []bool{false, false}},
		{"after a reload", 0, []bool{false}},
	} {
		network := load()
		_, send := forwarder(t, network, noPool, u, http.MethodGet)
		for i, want := range step.want {
			if reason := send(); reason != "" {
				t.Fatalf("%s: %q", step.name, reason)
			}
			if got := <-resumed; got != want {
				t.Fatalf("%s: connection %d resumed %v, want %v", step.name, i+1, got, want)
			}
			age(network, step.aged)
		}
	}
}

// The upstream answers each request with keep-alive and then closes the
// connection, so the connection is pooled and closes while the next request
// takes it. A failed reservation must not wait on the pool's own lock.
func TestPoolSurvivesCloseRace(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
					return
				}
				conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
			}()
		}
	}()
	_, send := forwarder(t, closed(), testPool, policy.Upstream{ID: "u", Dial: listener.Addr().String()}, http.MethodGet)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 3000 {
			send()
		}
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		// A panic, not t.Fatal: the cleanup's pool close would wait on the
		// same hung lock.
		panic("the pool hung when a closing connection was taken")
	}
}

// A request under a reloaded network closes the idle connections made under
// the earlier one, so the idle limit holds across a reload.
func TestPoolRetiresEarlierNetwork(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(s.Close)
	var current atomic.Pointer[Network]
	current.Store(closed())
	proxy, err := NewUpstreamProxy(bounds, testPool, current.Load, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Close)
	d := destination(t, policy.Upstream{ID: "u", Dial: s.Listener.Addr().String()}, http.MethodGet)
	send := func() {
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		if err := proxy.Forward(httptest.NewRecorder(), r.WithContext(Bind(context.Background(), d, ""))); err != nil {
			t.Fatal(err)
		}
	}
	send()
	waitIdle(t, proxy.pool, 1)
	current.Store(opened())
	send()
	waitIdle(t, proxy.pool, 1)
	if stats := proxy.Stats(); stats.Dials != 2 || stats.Reuses != 0 {
		t.Fatalf("the earlier connection was not retired: %d dials, %d reuses", stats.Dials, stats.Reuses)
	}
}
