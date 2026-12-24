// Enforcement refusals and the rate limit.

package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/issuertest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// Every refusal is decided at its stage, answered with its status, error code
// and request identifier, recorded with its reason (an ingress refusal in the
// ingress summary), and never handed on.
func TestEnforcementRefusals(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	p := e.ProtectedPolicy()
	p.Operations = append(p.Operations,
		policy.Operation{ID: "strict", API: "a", Method: "POST", Target: "/a/strict", Access: "allow", Auth: "required",
			Body: storetest.JSONBody(1024, `{"type":"object","additionalProperties":true,"required":["n"],"properties":{"n":{"type":"integer"}}}`)},
		policy.Operation{ID: "probe", API: "a", Method: "GET", Target: "/a/probe", Access: "allow", Auth: "none",
			Headers: json.RawMessage(`{"type":"object","additionalProperties":true,"required":["X-Probe"],"properties":{"X-Probe":{"type":"string","enum":["on"]}}}`)},
	)
	p.Permits = append(p.Permits, policy.Permit{Role: "WRITER", Operation: "strict"})
	gatewaytest.Seed(t, e.Database, p, gatewaytest.SeedOptions{})
	controller, _ := own(e, controllerConfig(e))
	blocked := store.BlockedAccounts{}.With(store.BlockedAccount{Subject: "carol", Reason: "test containment"})
	f := serveAuthority(e, controller, fixedAuthority{Controller: controller, blocked: &blocked})

	bearer := func(subject string) string { return "Bearer " + gatewaytest.Issuer.TokenFor(t, subject) }
	claims := func(changes map[string]any) string {
		return "Bearer " + gatewaytest.Issuer.Token(t, issuertest.Changed(issuertest.ValidClaims("alice"), changes))
	}
	valid := gatewaytest.Issuer.TokenFor(t, "alice")
	segments := strings.Split(valid, ".")
	tampered := segments[0] + "." + segments[1] + ".AAAA" + segments[2][4:]
	raw := func(request string) string { return request + "Host: gw\r\nConnection: close\r\n\r\n" }

	cases := []struct {
		name    string
		raw     string   // sent byte for byte when set
		method  string   // otherwise the request
		path    string   //
		ctype   string   //
		body    string   //
		header  []string // name/value pairs
		status  int
		code    string
		stage   string
		reason  string
		allowed string // expected Allow header
	}{
		{name: "absolute-form target with credentials", raw: raw("GET http://user@" + e.A.Addr + "/a/x HTTP/1.1\r\n"), status: http.StatusBadRequest, code: "bad_request", stage: "INGRESS", reason: "target"},
		{name: "tunnel", raw: raw("CONNECT " + e.A.Addr + " HTTP/1.1\r\n"), status: http.StatusBadRequest, code: "bad_request", stage: "INGRESS", reason: "connect"},
		{name: "protocol upgrade", raw: raw("GET /a/x HTTP/1.1\r\nUpgrade: websocket\r\n"), status: http.StatusBadRequest, code: "bad_request", stage: "INGRESS", reason: "upgrade"},
		{name: "Connection naming a gateway header", raw: raw("GET /a/x HTTP/1.1\r\nConnection: X-Gateway-Subject\r\n"), status: http.StatusBadRequest, code: "bad_request", stage: "INGRESS", reason: "connection_header"},
		{name: "declared length above the global ceiling", raw: raw("POST /a/item HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(pipeline.DefaultMaxBody+1) + "\r\n"),
			status: http.StatusRequestEntityTooLarge, code: "payload_too_large", stage: "INGRESS", reason: "too_large"},
		{name: "encoded dot segment", raw: raw("GET /a/%2e%2e/x HTTP/1.1\r\n"), status: http.StatusBadRequest, code: "bad_request", stage: "CANONICAL"},
		{name: "empty segment", raw: raw("GET /a//x HTTP/1.1\r\n"), status: http.StatusBadRequest, code: "bad_request", stage: "CANONICAL"},
		{name: "unknown target", method: "GET", path: "/zzz", status: http.StatusNotFound, code: "not_found", stage: "ROUTE"},
		{name: "method not declared", method: "DELETE", path: "/a/x", status: http.StatusMethodNotAllowed, code: "method_not_allowed", stage: "ROUTE", allowed: "GET"},
		{name: "denied operation", method: "GET", path: "/d", status: http.StatusForbidden, code: "forbidden", stage: "ACCESS"},
		{name: "no token", method: "GET", path: "/a/x", status: http.StatusUnauthorized, code: "unauthenticated", stage: "JWT", reason: "missing_credential"},
		{name: "expired token", method: "GET", path: "/a/x", header: []string{"Authorization", claims(map[string]any{"exp": time.Now().Add(-time.Minute).Unix()})},
			status: http.StatusUnauthorized, code: "unauthenticated", stage: "JWT", reason: "expired"},
		{name: "wrong audience", method: "GET", path: "/a/x", header: []string{"Authorization", claims(map[string]any{"aud": "other"})},
			status: http.StatusUnauthorized, code: "unauthenticated", stage: "JWT", reason: "wrong_audience"},
		{name: "signature altered", method: "GET", path: "/a/x", header: []string{"Authorization", "Bearer " + tampered},
			status: http.StatusUnauthorized, code: "unauthenticated", stage: "JWT", reason: "invalid_signature"},
		{name: "unsigned token", method: "GET", path: "/a/x", header: []string{"Authorization", "Bearer " + issuertest.EncodeSegment(`{"alg":"none"}`) + "." + segments[1] + "."},
			status: http.StatusUnauthorized, code: "unauthenticated", stage: "JWT", reason: "malformed_credential"},
		{name: "unknown subject", method: "GET", path: "/a/x", header: []string{"Authorization", bearer("mallory")},
			status: http.StatusForbidden, code: "forbidden", stage: "RBAC", reason: "no_permit"},
		{name: "subject without a permit", method: "POST", path: "/a/item", ctype: "application/json", body: `{"n":1}`, header: []string{"Authorization", bearer("bob")},
			status: http.StatusForbidden, code: "forbidden", stage: "RBAC", reason: "no_permit"},
		{name: "unknown role claimed in the verified token", method: "POST", path: "/a/item", ctype: "application/json", body: `{"n":1}`,
			header: []string{"Authorization", "Bearer " + gatewaytest.Issuer.Token(t, issuertest.Changed(issuertest.ValidClaims("bob"), map[string]any{"roles": []string{"ADMIN"}}))},
			status: http.StatusForbidden, code: "forbidden", stage: "RBAC", reason: "no_permit"},
		{name: "disabled subject", method: "GET", path: "/a/x", header: []string{"Authorization", bearer("carol")},
			status: http.StatusForbidden, code: "account_blocked", stage: "RBAC", reason: "account_blocked"},
		{name: "body where none is declared", method: "GET", path: "/a/x", body: "x", header: []string{"Authorization", bearer("alice")},
			status: http.StatusBadRequest, code: "bad_request", stage: "BODY", reason: "unexpected_body"},
		{name: "media type", method: "POST", path: "/a/item", ctype: "text/plain", body: `{"n":1}`, header: []string{"Authorization", bearer("alice")},
			status: http.StatusUnsupportedMediaType, code: "unsupported_media_type", stage: "BODY", reason: "media_type"},
		{name: "malformed JSON", method: "POST", path: "/a/item", ctype: "application/json", body: `{"n":`, header: []string{"Authorization", bearer("alice")},
			status: http.StatusBadRequest, code: "bad_request", stage: "BODY", reason: "malformed_json"},
		{name: "body schema", method: "POST", path: "/a/strict", ctype: "application/json", body: `{"n":"one"}`, header: []string{"Authorization", bearer("alice")},
			status: http.StatusBadRequest, code: "bad_request", stage: "VALIDATION", reason: "schema_mismatch"},
		{name: "required header missing", method: "GET", path: "/a/probe", status: http.StatusBadRequest, code: "bad_request", stage: "VALIDATION", reason: "header_mismatch"},
		{name: "header value outside its schema", method: "GET", path: "/a/probe", header: []string{"X-Probe", "off"},
			status: http.StatusBadRequest, code: "bad_request", stage: "VALIDATION", reason: "header_mismatch"},
		{name: "repeated header", raw: raw("GET /a/probe HTTP/1.1\r\nX-Probe: on\r\nX-Probe: on\r\n"),
			status: http.StatusBadRequest, code: "bad_request", stage: "VALIDATION", reason: "repeated_header"},
	}
	summarised, ingressIDs := map[string]int{}, []string{}
	for _, tc := range cases {
		var resp gatewaytest.Reply
		var body string
		if tc.raw != "" {
			resp, body = e.RawResponse(tc.raw)
		} else {
			resp, body = e.Exchange(tc.method, tc.path, tc.ctype, tc.body, tc.header...)
		}
		var reply struct {
			Error     string `json:"error"`
			RequestID string `json:"request_id"`
		}
		err := json.Unmarshal([]byte(body), &reply)
		if err != nil || resp.StatusCode != tc.status || reply.Error != tc.code || reply.RequestID == "" {
			t.Errorf("%s: %d %s (%v), want %d %s", tc.name, resp.StatusCode, body, err, tc.status, tc.code)
			continue
		}
		if tc.allowed != "" && resp.Header.Get("Allow") != tc.allowed {
			t.Errorf("%s: Allow %q", tc.name, resp.Header.Get("Allow"))
		}
		if tc.stage == "JWT" && resp.Header.Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("%s: WWW-Authenticate %q", tc.name, resp.Header.Get("WWW-Authenticate"))
		}
		if tc.stage == "INGRESS" {
			summarised[tc.reason]++
			ingressIDs = append(ingressIDs, reply.RequestID)
		} else if ev, reason := eventReason(e, reply.RequestID); ev["kind"] != "request.rejected" || ev["stage"] != tc.stage || ev["error"] != tc.code ||
			ev["status"] != float64(tc.status) || ev["decision"] != "reject" || reason != tc.reason {
			t.Errorf("%s: event %v, want %s at %s (%q)", tc.name, ev, tc.code, tc.stage, tc.reason)
		}
		if n := len(f.handed()); n != 0 {
			t.Fatalf("%s: %d requests handed on", tc.name, n)
		}
	}

	// The same operations admit valid requests.
	if code, _ := e.Request(http.MethodPost, "/a/strict", "application/json", `{"n":1}`, "Authorization", bearer("alice")); code != http.StatusOK {
		t.Fatalf("valid body: %d", code)
	}
	if code, _ := e.Get("/a/probe", "X-Probe", "on"); code != http.StatusOK {
		t.Fatalf("valid header: %d", code)
	}
	got := f.handed()
	if len(got) != 2 || got[0].body != `{"n":1}` || got[1].header.Get("X-Probe") != "on" {
		t.Fatalf("handed %+v", got)
	}
	e.AssertReceipts(0, 0, 0)
	checkIngressSummary(t, e, controller, summarised, ingressIDs)
}

// Rate limits count admitted requests per verified subject; a refusal is
// answered at the RATE stage and not handed on, and a publication keeps the
// counters, so a new generation forgives nothing.
func TestEnforcementRateLimit(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	p := e.ProtectedPolicy()
	p.Operations[0].Rate = storetest.Rate(2, 60)
	c, _, f := serveEnforcement(e, p, pipeline.Limits{})
	get := func(subject string) (int, string) {
		resp, body := e.Exchange(http.MethodGet, "/a/x", "", "", "Authorization", "Bearer "+gatewaytest.Issuer.TokenFor(t, subject))
		_, id := gatewaytest.RequestID(resp, body)
		return resp.StatusCode, id
	}
	for i := range 2 {
		if code, _ := get("alice"); code != http.StatusOK {
			t.Fatalf("alice request %d: %d", i+1, code)
		}
	}
	code, id := get("alice")
	if code != http.StatusTooManyRequests {
		t.Fatalf("third alice request: %d", code)
	}
	if ev := eventOf(e, id, 1); ev["stage"] != "RATE" || ev["error"] != "rate_limited" || ev["reason"] != "quota_exceeded" {
		t.Fatalf("refusal event %v", ev)
	}
	if code, _ := get("bob"); code != http.StatusOK {
		t.Fatalf("bob has his own counter: %d", code)
	}

	next := p
	next.Roles = append(slices.Clone(p.Roles), policy.Role{ID: "OTHER"})
	if outcome, status := c.Publish(context.Background(), "test", controller.Change{ID: "rate-continuity", Expected: 1, Policy: gatewaytest.MustJSON(next)}); status != http.StatusOK {
		t.Fatalf("publication: %d %+v", status, outcome)
	}
	if code, _ := get("alice"); code != http.StatusTooManyRequests {
		t.Fatalf("alice after the publication: %d, want 429", code)
	}
	if n := len(f.handed()); n != 3 {
		t.Fatalf("%d requests handed on, want 3", n)
	}
	e.AssertReceipts(0, 0, 0)
}
