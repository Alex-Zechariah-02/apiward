// Forwarding outcomes when an endpoint is probed or a client leaves.

package forward

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// An upstream moved from https back to http at one address is a different
// endpoint: the failures of the first never refuse requests to the second.
func TestEjectionSparesOtherTransport(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(server.Close)
	address := server.Listener.Addr().String()
	n := closed()
	proxy, send := forwarder(t, n, PoolSettings{EjectAfter: 1}, policy.Upstream{ID: "u", URL: "https://" + address, TLS: "system"}, http.MethodGet)
	if reason := send(); reason != "tls_handshake_failed" {
		t.Fatalf("https to a plain HTTP server: %q, want tls_handshake_failed", reason)
	}
	if reason := send(); reason != "upstream_ejected" {
		t.Fatalf("https after its failure: %q, want upstream_ejected", reason)
	}
	plain := Bind(t.Context(), destination(t, policy.Upstream{ID: "u", URL: "http://" + address}, http.MethodGet), n, "")
	if err := proxy.Forward(httptest.NewRecorder(), httptest.NewRequestWithContext(plain, http.MethodGet, "/x", nil)); err != nil {
		t.Fatalf("http at the same address: %q: %v", FailureReason(err), err)
	}
}

func TestProbeDialsWithIdleConnectionAvailable(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(server.Close)
	address := server.Listener.Addr().String()
	settings := PoolSettings{MaxIdle: 1, IdleTimeout: time.Minute, EjectAfter: 1}
	proxy, send := forwarder(t, closed(), settings, policy.Upstream{ID: "u", Dial: address}, http.MethodGet)
	var failure error
	handle := proxy.proxy.ErrorHandler
	proxy.proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		failure = err
		handle(w, r, err)
	}
	if reason := send(); reason != "" {
		t.Fatalf("seeding an idle connection: %q", reason)
	}
	requireIdle(t, proxy.pool, 1)
	proxy.ejector.result(endpoint{scheme: "http", address: address}, false, 0, time.Now().Add(-2*ejectFirst))
	var attempts atomic.Int64
	dial := proxy.transport.DialContext
	proxy.transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if attempts.Add(1) == 1 {
			return nil, net.ErrClosed
		}
		return dial(ctx, network, address)
	}
	if reason := send(); reason != "not_sent" {
		t.Fatalf("probe with a live idle connection and a failing fresh dial: %q, want not_sent", reason)
	}
	if reason := send(); reason != "upstream_ejected" {
		t.Fatalf("after the failed probe: %q, want upstream_ejected", reason)
	}
	// The failed probe doubled the ejection, so the clock moves past it.
	proxy.clock = shifted{proxy.clock, 2 * ejectFirst}
	if reason := send(); reason != "" {
		t.Fatalf("probe after the listener recovers: %q: %v", reason, failure)
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("probe dial attempts: %d, want 2", got)
	}
	if stats := proxy.Stats(); stats.Dials != 3 || stats.Reuses != 0 {
		t.Fatalf("seed and two probes: %d dials and %d reuses, want 3 dials and no reuses", stats.Dials, stats.Reuses)
	}
}

func TestLateClientCancelPreservesUpstreamFailure(t *testing.T) {
	t.Parallel()
	t.Run("before connection", func(t *testing.T) {
		lateCancel(t, false, "not_sent")
	})
	t.Run("after connection", func(t *testing.T) {
		lateCancel(t, true, "outcome_unknown")
	})
}

func lateCancel(t *testing.T, connect bool, want string) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(server.Close)
	upstream := policy.Upstream{ID: "u", Dial: server.Listener.Addr().String()}
	network := closed()
	proxy, send := forwarder(t, network, PoolSettings{EjectAfter: 1}, upstream, http.MethodGet)
	if !connect {
		proxy.transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
			return nil, net.ErrClosed
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	ctx, cancel := context.WithCancel(Bind(r.Context(), destination(t, upstream, r.Method), network, ""))
	defer cancel()
	handle := proxy.proxy.ErrorHandler
	proxy.proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		handle(w, r, err)
		cancel()
	}
	err := proxy.Forward(httptest.NewRecorder(), r.WithContext(ctx))
	if reason := FailureReason(err); reason != want {
		t.Errorf("upstream failure followed by client cancellation: %q, want %q", reason, want)
	}
	if !connect {
		if reason := send(); reason != "upstream_ejected" {
			t.Errorf("next request after dial failure and late client cancellation: %q, want upstream_ejected", reason)
		}
	}
}
