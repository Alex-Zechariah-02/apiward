// The upstream connection pool: connections are reused, a request that
// fails on a reused connection is sent again only when it changes no data
// and no response byte arrived, a connection the upstream closed while idle
// is not used, and one it closes as a request takes it never hangs the pool.

package forward

import (
	"bufio"
	"context"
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
		if err := proxy.Forward(rec, r.WithContext(Bind(context.Background(), d, n, ""))); err != nil {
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
		refuseRetry        bool
	}{
		{http.MethodPost, "outcome_unknown", 1, 2, false},
		{http.MethodGet, "", 2, 3, false},
		{http.MethodGet, "outcome_unknown", 1, 2, true},
	}
	for _, tc := range cases {
		name := tc.method
		if tc.refuseRetry {
			name += "/retry-dial-refused"
		}
		t.Run(name, func(t *testing.T) {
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
							if _, err := conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")); err != nil {
								t.Errorf("write upstream response: %v", err)
								return
							}
						}
					})
				}
			})
			proxy, send := forwarder(t, closed(), testPool, policy.Upstream{ID: "u", Dial: listener.Addr().String()}, tc.method)
			if reason := send(); reason != "" {
				t.Fatalf("first request: %q", reason)
			}
			waitIdle(t, proxy.pool, 1)
			if tc.refuseRetry {
				proxy.pool.transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
					return nil, errRefused
				}
			}
			if reason := send(); reason != tc.reason {
				t.Fatalf("delivery after failure on a reused connection: %q, want %q", reason, tc.reason)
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
		if err := proxy.Forward(httptest.NewRecorder(), r.WithContext(Bind(context.Background(), d, current.Load(), ""))); err != nil {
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

// Two requests answered without a body run on two connections while the
// pool keeps one; the connection the full pool cannot keep is closed only
// after its response reached the request, so both are forwarded.
func TestPoolFullKeepsBodylessResponse(t *testing.T) {
	var gate atomic.Pointer[chan struct{}]
	ready := make(chan struct{}, 2)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ready <- struct{}{}
		<-*gate.Load()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(s.Close)
	_, send := forwarder(t, closed(), PoolSettings{MaxIdle: 1, IdleTimeout: time.Hour}, policy.Upstream{ID: "u", Dial: s.Listener.Addr().String()}, http.MethodGet)
	for round := range 40 {
		open := make(chan struct{})
		gate.Store(&open)
		reasons := make(chan string, 2)
		for range 2 {
			go func() { reasons <- send() }()
		}
		<-ready
		<-ready
		close(open)
		for range 2 {
			if reason := <-reasons; reason != "" {
				t.Fatalf("round %d: a 204 the upstream sent failed with %q", round, reason)
			}
		}
	}
}
