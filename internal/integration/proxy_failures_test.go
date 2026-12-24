// Forwarding failures through the reverse proxy: bounded upstream errors and
// writes never replayed.

package integration

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// Upstream failures produce bounded, safe errors and never another
// destination.
func TestUpstreamFailuresAreContained(t *testing.T) {
	t.Parallel()
	t.Run("connection refused", func(t *testing.T) {
		e := gatewaytest.NewEnv(t)
		closed := gatewaytest.FreeAddr(t)
		gatewaytest.Seed(t, e.Database, e.PolicyWithUpstream(closed), gatewaytest.SeedOptions{})
		e.Start(gatewaytest.Binaries.Plain)
		code, body := e.Get("/z")
		if code != http.StatusBadGateway || !strings.Contains(body, `"upstream_unavailable"`) || strings.Contains(body, gatewaytest.Port(closed)) {
			t.Fatalf("refused upstream: %d %s", code, body)
		}
		e.AssertReceipts(0, 0, 0)
	})

	t.Run("response timeout", func(t *testing.T) {
		e := gatewaytest.NewEnv(t)
		gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
		e.WriteConfig(gatewaytest.ConfigOptions{HeaderTimeout: "1s"})
		release := make(chan struct{})
		defer close(release)
		e.A.Handle = func(w http.ResponseWriter, r *http.Request) bool {
			select {
			case <-release:
			case <-time.After(5 * time.Second):
			}
			return false
		}
		e.Start(gatewaytest.Binaries.Plain)
		started := time.Now()
		code, body := e.Get("/a/x")
		elapsed := time.Since(started)
		if code != http.StatusGatewayTimeout || !strings.Contains(body, `"upstream_timeout"`) || elapsed > 3*time.Second {
			t.Fatalf("slow upstream: %d %s after %v", code, body, elapsed)
		}
		// The request did arrive; the gateway cannot undo what the upstream did.
		e.AssertReceipts(1, 0, 0)
	})

	hijacked := func(reply string) func(w http.ResponseWriter, r *http.Request) bool {
		return func(w http.ResponseWriter, r *http.Request) bool {
			conn, buffered, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Errorf("hijacking the upstream connection for a raw response: %v", err)
				return true
			}
			if _, err := buffered.WriteString(reply); err != nil {
				t.Errorf("writing the raw upstream response: %v", err)
			}
			if err := buffered.Flush(); err != nil {
				t.Errorf("flushing the raw upstream response: %v", err)
			}
			conn.Close()
			return true
		}
	}

	t.Run("malformed response", func(t *testing.T) {
		e := gatewaytest.NewEnv(t)
		gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
		e.A.Handle = hijacked("this is not HTTP\r\n\r\n")
		e.Start(gatewaytest.Binaries.Plain)
		if code, body := e.Get("/a/x"); code != http.StatusBadGateway || !strings.Contains(body, `"upstream_unavailable"`) {
			t.Fatalf("malformed upstream response: %d %s", code, body)
		}
		e.AssertReceipts(1, 0, 0)
	})

	t.Run("truncated response", func(t *testing.T) {
		e := gatewaytest.NewEnv(t)
		gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
		e.A.Handle = hijacked("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789")
		e.Start(gatewaytest.Binaries.Plain)

		conn, err := net.Dial("tcp", e.DataAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprint(conn, "GET /a/x HTTP/1.1\r\nHost: gw\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		// The response is aborted: a head the gateway had not yet sent never
		// arrives, and a started body ends early.
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err == nil {
			received, readErr := io.ReadAll(resp.Body)
			t.Logf("truncated upstream body: client got status %d, %d of %d bytes, read error %v", resp.StatusCode, len(received), resp.ContentLength, readErr)
			if readErr == nil || len(received) >= 100 {
				t.Fatal("the client was not shown that the response is incomplete")
			}
		} else if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("truncated upstream body: %v", err)
		} else {
			t.Logf("truncated upstream body: the connection closed before a response (%v)", err)
		}
		e.AssertReceipts(1, 0, 0)

		// The proxy aborts the response, but the outcome is still recorded
		// as a failure rather than lost.
		events := e.EventsWhen(func(events []map[string]any) bool { return gatewaytest.CountKind(events, audit.RequestForwarded) == 1 })
		var outcome map[string]any
		for _, ev := range events {
			if ev["kind"] == audit.RequestForwarded {
				outcome = ev
			}
		}
		if outcome == nil {
			t.Fatal("no outcome event for the aborted response")
		}
		if outcome["decision"] != "upstream_failure" || outcome["error"] != "upstream_incomplete" ||
			stagesOf(t, outcome)["AUDIT"] != audit.StagePass || stagesOf(t, outcome)["BIND"] != audit.StagePass {
			t.Fatalf("outcome event %v", outcome)
		}
	})
}

// A request that may have changed state upstream is not replayed: the
// gateway sends every request once, a read as well as a write.
func TestRetriesNeverReplayWrites(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	e.A.Handle = func(w http.ResponseWriter, r *http.Request) bool {
		// Read the request, then drop the connection without answering.
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijacking the upstream connection before the response: %v", err)
			return true
		}
		conn.Close()
		return true
	}
	e.Start(gatewaytest.Binaries.Plain)

	if code, _ := e.Request(http.MethodPost, "/a/item", "application/json", `{"n":1}`); code != http.StatusBadGateway {
		t.Fatalf("interrupted write: %d", code)
	}
	e.AssertReceipts(1, 0, 0)

	// A read with the same failure is not resent either.
	e.ResetReceivers()
	if code, _ := e.Get("/a/x"); code != http.StatusBadGateway {
		t.Fatalf("interrupted read: %d", code)
	}
	e.AssertReceipts(1, 0, 0)
}
