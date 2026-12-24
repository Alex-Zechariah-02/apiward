// Header schema refusals, authentication and kept connections.

package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// A header schema may not declare a field whose validated value the upstream
// would not receive: the credential, hop-by-hop fields, Host, the body length
// and the forwarding fields. A publication declaring one is refused and the
// current generation stays.
func TestHeaderSchemaRefusesUnforwardedFields(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	c, _ := serveNative(e, e.KeywordPolicy(), forwardTimeouts)
	current := c.Current().ID()
	for i, name := range []string{"Via", "Connection", "Content-Length", "X-Forwarded-For"} {
		p := e.KeywordPolicy()
		p.Operations[0].Headers = json.RawMessage(`{"type":"object","additionalProperties":true,"properties":{"` + name + `":{"type":"string"}}}`)
		outcome, status := c.Publish(context.Background(), "test", controller.Change{ID: fmt.Sprintf("unforwarded-%d", i), Expected: 1, Policy: gatewaytest.MustJSON(p)})
		if status == http.StatusOK || outcome.Outcome != "rejected" || outcome.Reason != "INVALID_VALUE" ||
			outcome.Field != "operations[0].headers.properties."+name || c.Current().ID() != current {
			t.Errorf("%s: %d %+v, generation %s", name, status, outcome, c.Current().ID())
		}
		t.Logf("%s declared: %d %s %s at %s", name, status, outcome.Outcome, outcome.Reason, outcome.Field)
	}
	// The same operation with an end-to-end field is published.
	p := e.KeywordPolicy()
	p.Operations[0].Headers = json.RawMessage(`{"type":"object","additionalProperties":true,"required":["Accept"],"properties":{"Accept":{"type":"string","enum":["application/json"]}}}`)
	if outcome, status := c.Publish(context.Background(), "test", controller.Change{ID: "end-to-end", Expected: 1, Policy: gatewaytest.MustJSON(p)}); status != http.StatusOK {
		t.Fatalf("end-to-end field: %d %+v", status, outcome)
	}
	if code, body := e.Raw("GET /a/x HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nAccept: application/json\r\n\r\n"); code != http.StatusOK || body != "A ok" ||
		e.A.Receipts()[0].Headers.Get("Accept") != "application/json" {
		t.Fatalf("request under the published schema: %d %q", code, body)
	}
	if code, _ := e.Raw("GET /a/x HTTP/1.1\r\nHost: gw\r\nConnection: close, Accept\r\nAccept: application/json\r\n\r\n"); code != http.StatusBadRequest {
		t.Fatalf("validated Accept named in Connection: %d", code)
	}
	e.AssertReceipts(1, 0, 0)
}

// The compiler refuses every field that the proxy itself sets, changes or
// removes, whatever the proxy's list is: the test compares what a client
// sends with what an upstream receives.
func TestHeaderSchemaMatchesForwarding(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	serveNative(e, e.Policy(e.A, false), forwardTimeouts)
	sent := http.Header{}
	for _, name := range []string{
		"Accept", "Accept-Encoding", "Accept-Language", "Content-Type", "Cookie", "Idempotency-Key", "Origin", "Referer", "User-Agent", "X-Probe", "X-Real-Ip",
		"Authorization", "Keep-Alive", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "Te",
		"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Via", "X-Gateway-Subject", "X-Request-Id",
	} {
		sent.Set(name, "probe")
	}
	sent.Set("Expect", "100-continue")
	var request strings.Builder
	request.WriteString("GET /a/x HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n")
	if err := sent.Write(&request); err != nil {
		t.Fatal(err)
	}
	request.WriteString("\r\n")
	if status, body := e.Raw(request.String()); status != http.StatusOK {
		t.Fatalf("probe request: %d %s", status, body)
	}
	received := e.A.Receipts()[0].Headers
	changed := 0
	names := maps.Clone(sent)
	maps.Copy(names, received)
	for name := range names {
		if slices.Equal(sent.Values(name), received.Values(name)) {
			continue
		}
		changed++
		p := threeAPIPolicy()
		p.Operations[2].Headers = json.RawMessage(`{"type":"object","additionalProperties":true,"properties":{"` + name + `":{"type":"string"}}}`)
		if code := errorCode(compileErr(p)); code != policy.CodeInvalidValue {
			t.Errorf("%s: sent %q, received %q, but a schema may declare it (%q)", name, sent.Values(name), received.Values(name), code)
		}
	}
	if changed == 0 || received.Get("X-Probe") != "probe" {
		t.Fatalf("%d changed fields, received %v", changed, received)
	}
}

// Authentication and role authorisation stay authoritative around header
// validation: a subject permitted the write reaches the upstream with the
// validated header, the media type and the gateway's identity fields in place
// of forged ones; a subject without the permit, and a permitted subject naming
// a validated field in Connection, reach nothing.
func TestValidatedHeadersWithAuthentication(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	p := e.ProtectedPolicy()
	for i := range p.Operations {
		if p.Operations[i].ID == "write-a" {
			p.Operations[i].Headers = json.RawMessage(`{"type":"object","additionalProperties":true,"required":["Idempotency-Key"],"properties":{"Idempotency-Key":{"type":"string","minLength":8}}}`)
		}
	}
	serveNative(e, p, forwardTimeouts)
	write := func(subject, lines string) (int, string) {
		return e.RawExchange(fmt.Sprintf("POST /a/item HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nAuthorization: Bearer %s\r\n"+
			"Content-Type: application/json\r\nIdempotency-Key: k-123456\r\n%sContent-Length: %d\r\n\r\n%s",
			gatewaytest.Issuer.TokenFor(t, subject), lines, len(keywordItem), keywordItem), false)
	}

	forged := "X-Gateway-Subject: bob\r\nX-Gateway-Roles: ADMIN\r\nX-Forwarded-For: 203.0.113.9\r\n"
	if status, body := write("alice", forged); status != http.StatusOK || e.A.Count() != 1 {
		t.Fatalf("permitted write: %d %s with %d receipts", status, body, e.A.Count())
	}
	r := e.A.Receipts()[0]
	want := map[string]string{
		"Idempotency-Key": "k-123456", "Content-Type": "application/json", "X-Gateway-Subject": "alice",
		"X-Gateway-Roles": "WRITER", "X-Forwarded-For": "127.0.0.1", "Authorization": "",
	}
	for name, value := range want {
		if got := strings.Join(r.Headers.Values(name), "|"); got != value {
			t.Errorf("upstream received %s %q, want %q", name, got, value)
		}
	}
	if r.Body != keywordItem {
		t.Errorf("upstream received body %q", r.Body)
	}

	refused := []struct {
		name, subject, lines string
		status               int
		stage, reason        string
	}{
		{"subject without the permit", "bob", "", http.StatusForbidden, "RBAC", "no_permit"},
		{"validated header named in Connection", "alice", "Connection: Idempotency-Key\r\n", http.StatusBadRequest, "VALIDATION", "connection_nominated"},
		{"media type named in Connection", "alice", "Connection: content-type\r\n", http.StatusBadRequest, "VALIDATION", "connection_nominated"},
	}
	for _, tc := range refused {
		status, body := write(tc.subject, tc.lines)
		_, id := gatewaytest.RequestID(gatewaytest.Reply{StatusCode: status}, body)
		ev := eventOf(e, id, 1)
		reason, ok := ev["reason"].(string)
		if !ok {
			t.Fatalf("event reason %v is not a string: %v", ev["reason"], ev)
		}
		if status != tc.status || ev["stage"] != tc.stage || reason != tc.reason {
			t.Errorf("%s: %d %s, event %v, want %d at %s (%s)", tc.name, status, body, ev, tc.status, tc.stage, tc.reason)
		}
		t.Logf("%s: %d, %s at %s (%s), receipts A %d", tc.name, status, ev["kind"], ev["stage"], reason, e.A.Count())
	}
	e.AssertReceipts(1, 0, 0)
}

// The correction leaves ordinary use unchanged: a client connection kept
// alive carries an admitted request, a refused nomination and an admitted
// write in turn, and the upstream receives the two admitted ones.
func TestValidatedHeadersOnKeptConnection(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	serveNative(e, e.KeywordPolicy(), forwardTimeouts)
	conn, err := net.DialTimeout("tcp", e.DataAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	requests := []struct {
		request string
		status  int
	}{
		{"GET /a/probe HTTP/1.1\r\nHost: gw\r\nConnection: keep-alive\r\nX-Probe: on\r\n\r\n", http.StatusOK},
		{"GET /a/probe HTTP/1.1\r\nHost: gw\r\nConnection: keep-alive, X-Probe\r\nX-Probe: on\r\n\r\n", http.StatusBadRequest},
		{strings.Replace(itemRequest(""), "Connection: close", "Connection: keep-alive", 1), http.StatusOK},
	}
	for i, r := range requests {
		if _, err := io.WriteString(conn, r.request); err != nil {
			t.Fatalf("request %d write on the kept connection: %v", i+1, err)
		}
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatalf("request %d on the kept connection: %v", i+1, err)
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatalf("request %d drain on the kept connection: %v", i+1, err)
		}
		resp.Body.Close()
		if resp.StatusCode != r.status || resp.Close {
			t.Fatalf("request %d: %d (close %v), want %d on the same connection", i+1, resp.StatusCode, resp.Close, r.status)
		}
	}
	got := e.A.Receipts()
	if len(got) != 2 || got[0].Headers.Get("X-Probe") != "on" || got[1].Body != keywordItem || got[1].Headers.Get("Idempotency-Key") != "k-123456" {
		t.Fatalf("receipts %+v", got)
	}
}
