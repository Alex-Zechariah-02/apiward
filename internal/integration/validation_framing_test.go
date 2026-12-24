// Body ceilings at fixtures, trailers and interrupted bodies.

package integration

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// Through the real orders fixture: a valid order padded to exactly the
// effective ceiling creates an order from exactly the bytes sent, and one
// byte more is refused with 413, after authentication, authorisation and the
// rate limit when it is refused at the body stage, leaving no receipt and no
// state change. This holds with the global ceiling below, above and equal to
// the operation's, for every framing. Neither the token nor any body content
// is recorded in the audit log.
func TestBodyCeilingAtFixtures(t *testing.T) {
	t.Parallel()
	fixtures := gatewaytest.StartFixtures(t)
	orders := fixtures["orders"]
	token := gatewaytest.Issuer.TokenFor(t, "cust-001")
	order := `{"customer":"cust-001","item":"ITM-001","quantity":1}`
	authenticated := []string{"INGRESS", "CAPTURE", "CANONICAL", "ROUTE", "ACCESS", "JWT", "RBAC", "RATE"}

	configs := []struct {
		name              string
		global, operation int
	}{
		{"global below the operation", 1024, 2048},
		{"operation below the global", 16384, 1024},
		{"equal ceilings", 2048, 2048},
	}
	for _, c := range configs {
		e := gatewaytest.NewEnv(t)
		e.WriteConfig(gatewaytest.ConfigOptions{MaxBodyBytes: int64(c.global)})
		p := gatewaytest.FixturePolicy(fixtures)
		for i := range p.Operations {
			if p.Operations[i].ID == "orders.create" {
				p.Operations[i].Body = storetest.JSONBody(int64(c.operation), gatewaytest.OrdersCreateSchema)
			}
		}
		gatewaytest.Seed(t, e.Database, p, gatewaytest.SeedOptions{})
		e.Interruptible = true
		e.Start(gatewaytest.Binaries.Plain)
		ceiling := min(c.global, c.operation)
		var ingressIDs []string

		for _, framing := range bodyFramings() {
			for _, size := range []int{ceiling, ceiling + 1} {
				name := fmt.Sprintf("%s (global %d, operation %d), %s, %d bytes", c.name, c.global, c.operation, framing, size)
				body := order + strings.Repeat(" ", size-len(order))
				before, state := len(orders.Receipts()), orders.State().SHA256
				status, reply := e.SendBody(framing, "/orders", body, "Authorization", "Bearer "+token)
				receipts := orders.Receipts()
				if size == ceiling {
					if status != http.StatusCreated || len(receipts) != before+1 {
						t.Fatalf("%s: status %d (%s), %d new receipts, want 201 and one", name, status, reply, len(receipts)-before)
					}
					last := receipts[len(receipts)-1]
					if last.Operation != "orders.create" || last.BodyBytes != size || last.BodySHA256 != sha256Hex(body) ||
						!strings.HasPrefix(last.Effect, "created ORD-") || last.Authorization || last.Subject != "cust-001" {
						t.Errorf("%s: receipt %+v", name, last)
					}
					continue
				}

				stage, _ := gatewaytest.SizeRefusal(size, c.global)
				want := gatewaytest.ExpectedStages(authenticated, "BODY", audit.StageReject)
				_, id := gatewaytest.RequestID(gatewaytest.Reply{StatusCode: status}, reply)
				if stage == "INGRESS" {
					ingressIDs = append(ingressIDs, id)
					if status != http.StatusRequestEntityTooLarge {
						t.Errorf("%s: status %d (%s), want 413 at INGRESS", name, status, reply)
					}
				} else if events := e.RequestEvents(id, 1); status != http.StatusRequestEntityTooLarge || len(events) != 1 || events[0]["stage"] != stage || !gatewaytest.SameStages(events[0]["stages"], want) {
					t.Errorf("%s: status %d (%s), events %v, want 413 at %s", name, status, reply, events, stage)
				}
				if len(receipts) != before || orders.State().SHA256 != state {
					t.Fatalf("%s: a refused body reached the fixture (%d new receipts)", name, len(receipts)-before)
				}
			}
		}

		log, err := os.ReadFile(e.AuditLog)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(log), token) || strings.Contains(string(log), "quantity") || strings.Contains(string(log), "ITM-001") {
			t.Errorf("%s: the audit log records the token or body content", c.name)
		}
		if got := e.IngressSummary(); got["too_large"] != len(ingressIDs) || len(got) > 1 {
			t.Errorf("%s: ingress summary %v, want %d too_large", c.name, got, len(ingressIDs))
		}
		if ev := gatewaytest.RecordOf(e.AuditEvents(), ingressIDs); ev != nil {
			t.Errorf("%s: ingress refusal recorded on its own: %v", c.name, ev)
		}
	}
	accepted := len(configs) * len(bodyFramings())
	if counts := gatewaytest.ReceiptCounts(fixtures); counts["orders"] != accepted || counts["inventory"] != 0 || counts["reports"] != 0 {
		t.Fatalf("receipts %v, want the %d accepted orders only", counts, accepted)
	}
}

// A chunked body's trailer fields are not forwarded: the gateway reads the
// whole body and forwards it with a declared length. A client that waits for
// 100 Continue receives it once from the gateway, which reads an admitted
// request's body; the expectation is then met, so the body arrives intact
// without its Expect field and no second 100 Continue reaches the client
// (RFC 9110 section 10.1.1; forward/proxy.go).
func TestRequestTrailersAndExpectContinue(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	body := `{"n":1}`

	status, reply := e.RawExchange("POST /a/item HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nContent-Type: application/json\r\n"+
		"Transfer-Encoding: chunked\r\nTrailer: X-Trailer\r\n\r\n"+fmt.Sprintf("%x\r\n%s\r\n", len(body), body)+"0\r\nX-Trailer: t\r\n\r\n", false)
	if status != http.StatusOK {
		t.Fatalf("chunked request with a trailer: %d (%s)", status, reply)
	}
	first := e.A.Receipts()[0]
	if first.Body != body || first.Headers.Get("Content-Length") != "7" || len(first.Trailer) != 0 || first.Headers.Get("Trailer") != "" {
		t.Errorf("forwarded body %q, Content-Length %q, trailers %v, Trailer field %q",
			first.Body, first.Headers.Get("Content-Length"), first.Trailer, first.Headers.Get("Trailer"))
	}

	conn, err := net.DialTimeout("tcp", e.DataAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "POST /a/item HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nContent-Type: application/json\r\nExpect: 100-continue\r\nContent-Length: 7\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	interim, err := http.ReadResponse(reader, nil)
	if err != nil || interim.StatusCode != http.StatusContinue {
		t.Fatalf("interim response %v: %v", interim, err)
	}
	if _, err := io.WriteString(conn, body); err != nil {
		t.Fatal(err)
	}
	interims := 1
	final, err := http.ReadResponse(reader, nil)
	for err == nil && final.StatusCode == http.StatusContinue {
		interims++
		final, err = http.ReadResponse(reader, nil)
	}
	if err != nil || final.StatusCode != http.StatusOK || interims != 1 {
		t.Fatalf("final response %v after %d interim responses: %v", final, interims, err)
	}
	second := e.A.Receipts()[1]
	if second.Body != body || second.Headers.Get("Expect") != "" {
		t.Errorf("forwarded body %q with Expect %q", second.Body, second.Headers.Get("Expect"))
	}
	e.AssertReceipts(2, 0, 0)
}

// A client that stops sending part-way, or disconnects, never causes any
// part of its body to be forwarded.
func TestInterruptedBodiesAreNeverForwarded(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	const readTimeout = 2 * time.Second
	settings := e.NativeSettings()
	data := gatewaytest.Section(settings, "data")
	data["read_header_timeout"] = "1s"
	data["read_timeout"] = readTimeout.String()
	e.WriteNative(settings)
	e.Interruptible = true
	e.Start(gatewaytest.Binaries.Plain)

	head := "POST /a/item HTTP/1.1\r\nHost: gw\r\nContent-Type: application/json\r\nContent-Length: 200\r\n\r\n"
	// Disconnect after part of the body.
	conn, err := net.Dial("tcp", e.DataAddr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, head+`{"a":"`+strings.Repeat("x", 50)); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	// Stop sending, keep the connection open, and let the server's read
	// timeout end the request.
	stalled, err := net.Dial("tcp", e.DataAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	if _, err := io.WriteString(stalled, head+`{"a":`); err != nil {
		t.Fatal(err)
	}
	// A chunked body that ends without its final chunk.
	status, _ := e.RawExchange("POST /a/item HTTP/1.1\r\nHost: gw\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"a\":\r\n", true)
	if status != http.StatusBadRequest {
		t.Errorf("chunked body without its end: %d, want 400", status)
	}

	// The margin is for a loaded host; the default read timeout is longer than both.
	if err := stalled.SetReadDeadline(time.Now().Add(readTimeout + 5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if resp, err := http.ReadResponse(bufio.NewReader(stalled), nil); err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Errorf("stalled body: %v %v, want 400 at the read timeout", resp, err)
	}
	e.AssertReceipts(0, 0, 0)
	// Each failed read is counted at ingress: disconnect, stalled, chunked.
	if got := e.IngressSummary(); got["read_failed"] != 3 {
		t.Errorf("ingress summary %v, want 3 read_failed", got)
	}
	e.AssertReceipts(0, 0, 0)
}
