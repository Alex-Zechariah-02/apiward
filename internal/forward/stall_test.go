// Slow upstreams: one that accepts a connection and stops taking the request
// must end the exchange within its bounds, and a response that arrives slowly
// must reach the client as it arrives.

package forward

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func TestUpstreamThatStopsReadingTimesOut(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// The accepted connection is kept open and never read; cleanup ends a
	// pending accept and waits for its outcome, so nothing outlives the test.
	held := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			close(held)
			return
		}
		held <- conn
	}()
	t.Cleanup(func() {
		listener.Close()
		if conn, ok := <-held; ok {
			conn.Close()
		}
	})

	d := destination(t, policy.Upstream{ID: "u", Dial: listener.Addr().String()}, http.MethodPost)
	short := UpstreamTimeouts{Dial: time.Second, ResponseHeader: 300 * time.Millisecond, ReadIdle: time.Second}
	proxy, err := NewUpstreamProxy(short, testPool, closed, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	// Far more than the socket buffers hold, so the write itself must stall.
	body := bytes.NewReader(make([]byte, 32<<20))
	r := httptest.NewRequest(http.MethodPost, "/x", body)
	done := make(chan error, 1)
	go func() {
		done <- proxy.Forward(httptest.NewRecorder(), r.WithContext(Bind(context.Background(), d, closed(), "")))
	}()
	select {
	case err := <-done:
		status, code := ForwardFailure(err)
		if !errors.Is(err, ErrUpstreamTimeout) || status != http.StatusGatewayTimeout || code.String() != "upstream_timeout" || FailureReason(err) != "outcome_unknown" {
			t.Fatalf("%v maps to %d %s (%s)", err, status, code, FailureReason(err))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the exchange is still writing to an upstream that stopped reading")
	}
}

// A response with a declared length whose body arrives slowly reaches the
// client as it arrives: its headers do not wait for the upstream to finish.
func TestSlowResponseStreams(t *testing.T) {
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "2")
		if _, err := w.Write([]byte("a")); err != nil {
			t.Errorf("writing the first byte: %v", err)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("the upstream response writer cannot flush")
			return
		}
		flusher.Flush()
		<-release
		if _, err := w.Write([]byte("b")); err != nil {
			t.Errorf("writing the second byte: %v", err)
			return
		}
	}))
	t.Cleanup(upstream.Close)
	d := destination(t, policy.Upstream{ID: "u", Dial: upstream.Listener.Addr().String()}, http.MethodGet)
	proxy, err := NewUpstreamProxy(UpstreamTimeouts{Dial: time.Second, ResponseHeader: time.Second, ReadIdle: 10 * time.Second}, testPool, closed, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := proxy.Forward(w, r.WithContext(Bind(r.Context(), d, closed(), ""))); err != nil {
			t.Errorf("forwarding a slow response: %v", err)
		}
	}))
	t.Cleanup(front.Close)

	client := front.Client()
	client.Timeout = 10 * time.Second
	started := time.Now()
	resp, err := client.Get(front.URL + "/x")
	waited := time.Since(started)
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != "ab" {
		t.Fatalf("body %q, %v", body, err)
	}
	if waited > 2*time.Second {
		t.Fatalf("headers reached the client after %s, when the upstream finished", waited)
	}
}
