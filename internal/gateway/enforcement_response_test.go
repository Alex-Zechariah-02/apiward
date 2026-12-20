// Enforcement responses and trusted binding.

package gateway

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/forward"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
)

const requestTimeout = 5 * time.Second

// The forwarder's response and failures reach the client and the outcome
// event truthfully: a failure before any response is answered by the gateway
// with its mapped status, an aborted response stays aborted, and a cancelled
// request is not recorded as forwarded.
func TestEnforcementResponses(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	_, _, f := serveEnforcement(e, e.Policy(e.A, false), pipeline.Limits{})
	forwardedEvent := func(id string) map[string]any { return eventOf(e, id, 2) }

	t.Run("informational then final", func(t *testing.T) {
		f.setRespond(func(w http.ResponseWriter, r *http.Request) error {
			w.Header().Set("Link", "</style.css>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
			w.WriteHeader(http.StatusAccepted)
			if _, err := io.WriteString(w, "accepted"); err != nil {
				t.Errorf("writing the accepted response: %v", err)
				return err
			}
			return nil
		})
		var early []string
		trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
			early = append(early, fmt.Sprint(code, " ", header.Get("Link")))
			return nil
		}}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, "http://"+e.DataAddr+"/a/x", nil)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Timeout: requestTimeout}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if len(early) != 1 || early[0] != "103 </style.css>; rel=preload" {
			t.Fatalf("informational responses received: %q", early)
		}
		id := f.handed()[len(f.handed())-1].header.Get("X-Request-Id")
		if ev := forwardedEvent(id); resp.StatusCode != http.StatusAccepted || string(body) != "accepted" || ev["status"] != float64(http.StatusAccepted) || ev["decision"] != "forwarded" {
			t.Fatalf("%d %q, event %v", resp.StatusCode, body, ev)
		}
	})

	failures := []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"upstream timed out", fmt.Errorf("waiting for headers: %w", forward.ErrUpstreamTimeout), http.StatusGatewayTimeout, "upstream_timeout"},
		{"no upstream", fmt.Errorf("source failed: %w", forward.ErrNoUpstream), http.StatusServiceUnavailable, "gateway_unavailable"},
		{"upstream unreachable", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}, http.StatusBadGateway, "upstream_unavailable"},
	}
	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			f.setRespond(func(w http.ResponseWriter, r *http.Request) error { return tc.err })
			resp, body := e.Exchange(http.MethodGet, "/a/x", "", "", "")
			_, id := gatewaytest.RequestID(resp, body)
			ev := forwardedEvent(id)
			if resp.StatusCode != tc.status || !strings.Contains(body, `"error":"`+tc.code+`"`) || ev["decision"] != "upstream_failure" ||
				ev["error"] != tc.code || ev["status"] != float64(tc.status) || !forwardedStages(ev) {
				t.Fatalf("%d %s, event %v", resp.StatusCode, body, ev)
			}
			if strings.Contains(body, "connection refused") || strings.Contains(body, "source failed") {
				t.Fatalf("the reply discloses the failure: %s", body)
			}
		})
	}

	t.Run("aborted after the status", func(t *testing.T) {
		f.setRespond(func(w http.ResponseWriter, r *http.Request) error {
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusOK)
			if _, err := io.WriteString(w, "partial"); err != nil {
				t.Errorf("writing the partial response: %v", err)
				return err
			}
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Errorf("flushing the partial response: %v", err)
			}
			panic(http.ErrAbortHandler)
		})
		conn, err := net.Dial("tcp", e.DataAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "GET /a/x HTTP/1.1\r\nHost: gw\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || string(data) != "partial" || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("aborted response: %d %q %v", resp.StatusCode, data, err)
		}
		id := f.handed()[len(f.handed())-1].header.Get("X-Request-Id")
		if ev := forwardedEvent(id); ev["decision"] != "upstream_failure" || ev["error"] != "upstream_incomplete" || ev["status"] != float64(http.StatusOK) {
			t.Fatalf("event %v", ev)
		}
	})

	t.Run("client cancels", func(t *testing.T) {
		entered := make(chan struct{})
		f.setRespond(func(w http.ResponseWriter, r *http.Request) error {
			close(entered)
			<-r.Context().Done()
			return r.Context().Err()
		})
		ctx, cancel := context.WithCancel(context.Background())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+e.DataAddr+"/a/x", nil)
		if err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() {
			client := &http.Client{Timeout: requestTimeout}
			resp, err := client.Do(req)
			if err == nil {
				resp.Body.Close()
			}
			result <- err
		}()
		<-entered
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("client: %v", err)
		}
		id := f.handed()[len(f.handed())-1].header.Get("X-Request-Id")
		if ev := forwardedEvent(id); ev["decision"] != "upstream_failure" || ev["error"] != "upstream_unavailable" {
			t.Fatalf("event %v", ev)
		}
	})
	e.AssertReceipts(0, 0, 0)
}

// The trusted binding comes only from the captured generation: no client
// field can choose or change the destination. The forwarder sends a request
// without a binding nowhere (TestNativeForwardingBinding).
func TestEnforcementTrustedBinding(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	_, _, f := serveEnforcement(e, e.Policy(e.A, true), pipeline.Limits{})
	// Every field a client could use to name a destination names B.
	forged := "Host: " + e.B.Addr + "\r\nX-Forwarded-Host: " + e.B.Addr + "\r\nForwarded: host=" + e.B.Addr +
		"\r\nX-Gateway-Upstream: B\r\nX-Gateway-Dial: " + e.B.Addr + "\r\nConnection: close\r\n\r\n"
	if code, _ := e.Raw("GET /a/x HTTP/1.1\r\n" + forged); code != http.StatusOK {
		t.Fatalf("request with forged destination fields: %d", code)
	}
	if code, _ := e.Raw("GET /b/x HTTP/1.1\r\nHost: " + e.A.Addr + "\r\nConnection: close\r\n\r\n"); code != http.StatusOK {
		t.Fatalf("request to /b: %d", code)
	}
	got := f.handed()
	if len(got) != 2 || !got[0].bound || got[0].dial != e.A.Addr || !got[1].bound || got[1].dial != e.B.Addr {
		t.Fatalf("bindings %+v, want A then B", got)
	}
	// The inbound Host is kept for the upstream, as before, but decides nothing.
	if got[0].host != e.B.Addr || got[0].header.Get("X-Gateway-Upstream") != "" || got[0].header.Get("X-Gateway-Dial") != "" {
		t.Fatalf("handed host %q, headers %v", got[0].host, got[0].header)
	}
	e.AssertReceipts(0, 0, 0)
}

// forwardedStages reports whether ev carries recorded stage results with AUDIT
// and BIND passed.
func forwardedStages(ev map[string]any) bool {
	stages, ok := ev["stages"].(map[string]any)
	return ok && stages["AUDIT"] == "PASS" && stages["BIND"] == "PASS"
}
