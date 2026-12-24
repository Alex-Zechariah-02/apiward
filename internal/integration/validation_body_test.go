// Body ceiling on actual bytes.

package integration

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// bodyFramings are the request framings the data plane serves for a body:
// HTTP/1.1 with a declared length or chunked.
func bodyFramings() []string {
	return []string{"declared", "chunked"}
}

// The effective body ceiling is the smaller of the global ceiling (its
// default in the test configuration) and the operation's own, and it bounds the
// bytes actually read whatever the framing: a declared length or a chunked
// body. A body of exactly the ceiling reaches the upstream whole, with a
// declared length; one byte more is refused with 413 and reaches no upstream.
func TestBodyCeilingAppliesToActualBytes(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	const global = pipeline.DefaultMaxBody
	p := e.Policy(e.A, false)
	p.Operations = append(p.Operations,
		policy.Operation{ID: "large", API: "a", Method: "POST", Target: "/a/large", Access: "allow", Auth: "none", Body: storetest.JSONBody(2*global, storetest.AnyObject)},
		policy.Operation{ID: "small", API: "a", Method: "POST", Target: "/a/small", Access: "allow", Auth: "none", Body: storetest.JSONBody(global/2, storetest.AnyObject)},
		policy.Operation{ID: "equal", API: "a", Method: "POST", Target: "/a/equal", Access: "allow", Auth: "none", Body: storetest.JSONBody(global, storetest.AnyObject)},
	)
	gatewaytest.Seed(t, e.Database, p, gatewaytest.SeedOptions{})
	e.Interruptible = true
	e.Start(gatewaytest.Binaries.Plain)
	var ingressIDs []string
	ingress := map[string]int{}
	routed := []string{"INGRESS", "CAPTURE", "CANONICAL", "ROUTE", "ACCESS"}

	operations := []struct {
		name, path string
		ceiling    int
	}{
		{"global below the operation", "/a/large", global},
		{"operation below the global", "/a/small", global / 2},
		{"equal ceilings", "/a/equal", global},
	}
	forwarded := 0
	for _, op := range operations {
		for _, framing := range bodyFramings() {
			for _, size := range []int{op.ceiling, op.ceiling + 1} {
				name := fmt.Sprintf("%s, %s, %d bytes", op.name, framing, size)
				body := gatewaytest.SizedBody("", size)
				status, reply := e.SendBody(framing, op.path, body)
				if size == op.ceiling {
					forwarded++
					receipts := e.A.Receipts()
					if status != http.StatusOK || len(receipts) != forwarded {
						t.Fatalf("%s: status %d (%s), %d receipts, want 200 and %d", name, status, reply, len(receipts), forwarded)
					}
					last := receipts[forwarded-1]
					if last.Body != body || last.Headers.Get("Content-Length") != strconv.Itoa(size) || len(last.Trailer) != 0 {
						t.Errorf("%s: upstream received %d bytes (intact %v) with Content-Length %q",
							name, len(last.Body), last.Body == body, last.Headers.Get("Content-Length"))
					}
					continue
				}

				stage, reason := gatewaytest.SizeRefusal(size, global)
				want := gatewaytest.Unrated(gatewaytest.Public(gatewaytest.ExpectedStages(routed, "BODY", audit.StageReject)))
				_, id := gatewaytest.RequestID(gatewaytest.Reply{StatusCode: status}, reply)
				if stage == "INGRESS" {
					ingress[reason]++
					ingressIDs = append(ingressIDs, id)
					if status != http.StatusRequestEntityTooLarge || id == "" {
						t.Errorf("%s: status %d with request ID %q (%s), want 413 at INGRESS", name, status, id, reply)
					}
				} else if events := e.RequestEvents(id, 1); status != http.StatusRequestEntityTooLarge || len(events) != 1 || events[0]["kind"] != audit.RequestRejected ||
					events[0]["stage"] != stage || events[0]["status"] != float64(http.StatusRequestEntityTooLarge) || events[0]["error"] != "payload_too_large" ||
					!gatewaytest.SameStages(events[0]["stages"], want) {
					t.Errorf("%s: status %d (%s), events %v, want 413 at %s", name, status, reply, events, stage)
				} else if got, ok := events[0]["reason"].(string); !ok || got != reason {
					t.Errorf("%s: reason %q, want %q", name, got, reason)
				}
				if n := e.A.Count(); n != forwarded {
					t.Fatalf("%s: %d receipts, want %d: a refused body was forwarded", name, n, forwarded)
				}
			}
		}
	}

	// A chunked body that announces more than the ceiling and stalls one byte
	// past it is refused at once: the read stops at the ceiling instead of
	// waiting for the rest, and the connection is closed.
	conn, err := net.DialTimeout("tcp", e.DataAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if _, err := io.WriteString(conn, "POST /a/large HTTP/1.1\r\nHost: gw\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"+
		fmt.Sprintf("%x\r\n", 2*global)+gatewaytest.SizedBody("", 2*global)[:global+1]); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("stalled chunked body: %v", err)
	}
	reply, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("stalled chunked body reply: %v", err)
	}
	_, id := gatewaytest.RequestID(gatewaytest.Reply{StatusCode: resp.StatusCode}, string(reply))
	ingress["too_large"]++
	ingressIDs = append(ingressIDs, id)
	if id == "" {
		t.Errorf("stalled chunked body: no request ID in %s", reply)
	}
	if elapsed := time.Since(started); resp.StatusCode != http.StatusRequestEntityTooLarge || !resp.Close || elapsed > 5*time.Second {
		t.Errorf("stalled chunked body: %d after %v, connection closed %v; want 413 at once with the connection closed", resp.StatusCode, elapsed, resp.Close)
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("stalled chunked body: the gateway kept the connection open after its 413 (%v)", err)
	}
	conn.Close()

	// Framing as the HTTP server reads it: an invalid chunk fails the read; a
	// chunked body overrides a declared length (RFC 9112 section 6.3), so a
	// small declared length cannot hide a large body; and an HTTP/1.0 request
	// has no chunked framing, so its body is empty. None is forwarded.
	head := "POST /a/large HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nContent-Type: application/json\r\n"
	framingCases := []struct {
		name, request string
		status        int
		stage, reason string
	}{
		{"invalid chunk size", head + "Transfer-Encoding: chunked\r\n\r\nzz\r\n{}\r\n0\r\n\r\n", http.StatusBadRequest, "INGRESS", "read_failed"},
		{"declared length with a chunked body above the ceiling",
			head + "Content-Length: 10\r\nTransfer-Encoding: chunked\r\n\r\n" + gatewaytest.ChunkedBody(gatewaytest.SizedBody("", global+1), 4096), http.StatusRequestEntityTooLarge, "INGRESS", "too_large"},
		{"HTTP/1.0 chunked body above the ceiling", strings.Replace(head, "HTTP/1.1", "HTTP/1.0", 1) +
			"Transfer-Encoding: chunked\r\n\r\n" + gatewaytest.ChunkedBody(gatewaytest.SizedBody("", global+1), 4096), http.StatusBadRequest, "BODY", "malformed_json"},
	}
	for _, tc := range framingCases {
		status, reply := e.RawExchange(tc.request, false)
		_, id := gatewaytest.RequestID(gatewaytest.Reply{StatusCode: status}, reply)
		if tc.stage == "INGRESS" {
			ingress[tc.reason]++
			ingressIDs = append(ingressIDs, id)
			if status != tc.status || id == "" {
				t.Errorf("%s: status %d with request ID %q (%s), want %d at INGRESS", tc.name, status, id, reply, tc.status)
			}
			continue
		}
		// The answer and its request ID come first, so a missing record is told
		// apart from a wrong answer.
		if status != tc.status || id == "" {
			t.Errorf("%s: status %d with request ID %q (%s), want %d", tc.name, status, id, reply, tc.status)
			continue
		}
		events := e.RequestEvents(id, 1)
		if len(events) != 1 || events[0]["stage"] != tc.stage || events[0]["reason"] != tc.reason {
			t.Errorf("%s: events %v, want one at %s with reason %s", tc.name, events, tc.stage, tc.reason)
		}
	}
	if n := e.A.Count(); n != forwarded {
		t.Fatalf("%d receipts after the framing cases, want %d", n, forwarded)
	}

	// Concurrent chunked requests at and one byte above the ceiling, whose
	// length is known only as they are read: each accepted body arrives once
	// and intact, and no refused body arrives.
	e.ResetReceivers()
	var mu sync.Mutex
	var accepted []string
	var wg sync.WaitGroup
	for client := range 8 {
		wg.Go(func() {
			for i := range 8 {
				size := global + i%2
				body := gatewaytest.SizedBody(fmt.Sprintf("c%d-%d-", client, i), size)
				status, reply := e.SendBody("chunked", "/a/large", body)
				want := http.StatusOK
				if size > global {
					want = http.StatusRequestEntityTooLarge
				}
				_, id := gatewaytest.RequestID(gatewaytest.Reply{StatusCode: status}, reply)
				if status != want {
					t.Errorf("concurrent chunked %d bytes: status %d (%s), want %d", size, status, reply, want)
				}
				mu.Lock()
				if status == http.StatusOK {
					accepted = append(accepted, body)
				} else {
					ingress["too_large"]++
					ingressIDs = append(ingressIDs, id)
					if id == "" {
						t.Errorf("concurrent chunked %d bytes: no request ID in %s", size, reply)
					}
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	var received []string
	for _, r := range e.A.Receipts() {
		received = append(received, r.Body)
	}
	slices.Sort(accepted)
	slices.Sort(received)
	if len(accepted) != 32 || !slices.Equal(received, accepted) {
		t.Fatalf("concurrent: %d accepted, %d received, equal %v", len(accepted), len(received), slices.Equal(received, accepted))
	}
	e.AssertReceipts(32, 0, 0)
	// Bodies above the global ceiling, declared or read, and the failed read
	// are counted at ingress.
	if got := e.IngressSummary(); !maps.Equal(got, ingress) {
		t.Errorf("ingress summary %v, want %v", got, ingress)
	}
	if ev := gatewaytest.RecordOf(e.AuditEvents(), ingressIDs); ev != nil {
		t.Errorf("ingress refusal recorded on its own: %v", ev)
	}
}
