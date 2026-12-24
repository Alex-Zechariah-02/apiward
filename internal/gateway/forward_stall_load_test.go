// Stalled and abandoned upstream exchanges under load.

package gateway

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// Under load, every stalled or abandoned exchange ends within its bound and
// releases its upstream request and connection: no transport goroutine is
// left once the clients are done.
func TestNativeForwardingReleasesStalledExchanges(t *testing.T) {
	// Serial: counts gateway goroutines across the whole test process.
	const transportGoroutine = "net/http.(*persistConn)."
	e := gatewaytest.NewEnv(t)
	timeouts := forwardTimeouts
	timeouts.ReadIdle = 300 * time.Millisecond
	serveNative(e, e.Policy(e.A, false), timeouts)
	before := goroutines(transportGoroutine)
	var cancelled, busiest atomic.Int64
	e.A.Handle = func(w http.ResponseWriter, r *http.Request) bool {
		if _, err := io.WriteString(w, "partial"); err != nil {
			t.Errorf("writing the partial response: %v", err)
			return true
		} else if flusher, ok := w.(http.Flusher); !ok {
			t.Error("the response writer cannot flush")
			return true
		} else {
			flusher.Flush()
		}
		if running := int64(goroutines(transportGoroutine)); running > int64(before) {
			busiest.Store(running)
		}
		select {
		case <-r.Context().Done():
			cancelled.Add(1)
		case <-time.After(30 * time.Second):
		}
		return true
	}
	const stalled, abandoned = 16, 8
	started := time.Now()
	var clients sync.WaitGroup
	for i := range stalled + abandoned {
		clients.Go(func() {
			conn, err := net.DialTimeout("tcp", e.DataAddr, 5*time.Second)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
				t.Error(err)
				return
			}
			if _, err := io.WriteString(conn, "GET /a/x HTTP/1.1\r\nHost: gw\r\n\r\n"); err != nil {
				t.Error(err)
				return
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Error(err)
				return
			}
			first := make([]byte, len("partial"))
			if _, err := io.ReadFull(resp.Body, first); err != nil {
				t.Error(err)
				return
			}
			if i >= stalled {
				return // the client leaves
			}
			if _, err := io.ReadAll(resp.Body); err == nil {
				t.Error("a stalled response was completed")
			}
		})
	}
	clients.Wait()
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Errorf("stalled exchanges ended after %v", elapsed)
	}
	gatewaytest.WaitFor(t, time.Now().Add(5*time.Second), "every upstream request to be cancelled", func() bool { return cancelled.Load() == stalled+abandoned })
	// A frame that names no running goroutine would make the release check pass always.
	if busiest.Load() == 0 {
		t.Fatalf("no goroutine in %s was seen during the exchanges", transportGoroutine)
	}
	waitGoroutines(t, transportGoroutine, before)
	incomplete := 0
	for _, ev := range e.EventsWhen(func(events []map[string]any) bool {
		return gatewaytest.CountKind(events, "request.forwarded") == stalled+abandoned
	}) {
		if ev["kind"] == "request.forwarded" && ev["error"] == "upstream_incomplete" {
			incomplete++
		}
	}
	if incomplete != stalled+abandoned {
		t.Fatalf("%d incomplete outcomes, want %d", incomplete, stalled+abandoned)
	}
	e.AssertReceipts(stalled+abandoned, 0, 0)
}
