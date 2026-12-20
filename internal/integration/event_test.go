// Request event envelopes: stages reached, injection and leakage.

package integration

import (
	"bytes"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// unvalidated marks schema validation as not applicable, for an operation
// that declares neither a body nor a header schema.
func unvalidated(stages map[string]any) map[string]any {
	stages["VALIDATION"] = audit.StageNotApplicable
	return stages
}

// Each request event names its terminal stage, the generation and operation
// it was decided under, and only the stages that actually ran. These
// operations are public, so authentication, authorisation and rate limiting
// are reported as not applicable once the operation is known; a stage after
// the terminal one is never reported as passed.
func TestEventEnvelopeReflectsStagesReached(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	e.Interruptible = true // the ingress summary is read after a graceful stop
	gatewaytest.Seed(t, e.Database, e.PolicyWithUpstream(gatewaytest.FreeAddr(t)), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	g := e.Status().Generation

	beforeRoute := []string{"INGRESS", "CAPTURE", "CANONICAL"}
	routed := append(beforeRoute, "ROUTE")
	checked := append(routed, "ACCESS")
	admitted := append(checked, "BODY")
	validated := append(slices.Clone(admitted), "VALIDATION")
	// An admission record is written only once AUDIT has passed; the forwarded
	// outcome record also carries BIND.
	audited := func(stages []string) []string { return append(slices.Clone(stages), "AUDIT") }
	bound := func(stages []string) []string { return append(audited(stages), "BIND") }

	type expected struct {
		kind, stage, decision, errorCode, operation string
		status                                      int
		stages                                      map[string]any
	}
	cases := []struct {
		name    string
		request func() (int, string) // returns status and the request ID
		want    []expected
	}{
		{"admitted and forwarded", func() (int, string) {
			code, _ := e.Get("/a/x")
			return code, e.A.Receipts()[len(e.A.Receipts())-1].RequestID
		}, []expected{
			{"request.admitted", "AUDIT", "admit", "", "read-a", 0, unvalidated(gatewaytest.Unrated(gatewaytest.Public(gatewaytest.ExpectedStages(audited(admitted), "", ""))))},
			{"request.forwarded", "FORWARD", "forwarded", "", "read-a", http.StatusOK, unvalidated(gatewaytest.Unrated(gatewaytest.Public(gatewaytest.ExpectedStages(bound(admitted), "", ""))))},
		}},
		{"validated body forwarded", func() (int, string) {
			code, _ := e.Request(http.MethodPost, "/a/item", "application/json", `{"n":1}`)
			return code, e.A.Receipts()[len(e.A.Receipts())-1].RequestID
		}, []expected{
			{"request.admitted", "AUDIT", "admit", "", "write-a", 0, gatewaytest.Unrated(gatewaytest.Public(gatewaytest.ExpectedStages(audited(validated), "", "")))},
			{"request.forwarded", "FORWARD", "forwarded", "", "write-a", http.StatusOK, gatewaytest.Unrated(gatewaytest.Public(gatewaytest.ExpectedStages(bound(validated), "", "")))},
		}},
		{"upstream refused", func() (int, string) { return gatewaytest.RequestID(e.Exchange(http.MethodGet, "/z", "", "")) }, []expected{
			{"request.admitted", "AUDIT", "admit", "", "read-z", 0, unvalidated(gatewaytest.Unrated(gatewaytest.Public(gatewaytest.ExpectedStages(audited(admitted), "", ""))))},
			{"request.forwarded", "FORWARD", "upstream_failure", "upstream_unavailable", "read-z", http.StatusBadGateway, unvalidated(gatewaytest.Unrated(gatewaytest.Public(gatewaytest.ExpectedStages(bound(admitted), "", ""))))},
		}},
		{"protocol upgrade", func() (int, string) {
			return gatewaytest.RequestID(e.Exchange(http.MethodGet, "/a/x", "", "", "Connection", "Upgrade", "Upgrade", "websocket"))
		}, nil}, // counted in the ingress summary, not recorded on its own
		{"non-canonical path", func() (int, string) { return gatewaytest.RequestID(e.Exchange(http.MethodGet, "/a/%2e%2e/d", "", "")) }, []expected{
			{"request.rejected", "CANONICAL", "reject", "bad_request", "", http.StatusBadRequest, gatewaytest.ExpectedStages([]string{"INGRESS", "CAPTURE"}, "CANONICAL", audit.StageReject)},
		}},
		{"unmatched", func() (int, string) { return gatewaytest.RequestID(e.Exchange(http.MethodGet, "/nothing", "", "")) }, []expected{
			{"request.rejected", "ROUTE", "reject", "not_found", "", http.StatusNotFound, gatewaytest.ExpectedStages(beforeRoute, "ROUTE", audit.StageReject)},
		}},
		{"wrong method", func() (int, string) { return gatewaytest.RequestID(e.Exchange(http.MethodDelete, "/a/x", "", "")) }, []expected{
			{"request.rejected", "ROUTE", "reject", "method_not_allowed", "", http.StatusMethodNotAllowed, gatewaytest.ExpectedStages(beforeRoute, "ROUTE", audit.StageReject)},
		}},
		{"denied", func() (int, string) { return gatewaytest.RequestID(e.Exchange(http.MethodGet, "/d", "", "")) }, []expected{
			{"request.rejected", "ACCESS", "reject", "forbidden", "denied", http.StatusForbidden, gatewaytest.ExpectedStages(routed, "ACCESS", audit.StageReject)},
		}},
		{"wrong media type", func() (int, string) {
			return gatewaytest.RequestID(e.Exchange(http.MethodPost, "/a/item", "text/plain", "{}"))
		}, []expected{
			{"request.rejected", "BODY", "reject", "unsupported_media_type", "write-a", http.StatusUnsupportedMediaType, gatewaytest.Unrated(gatewaytest.Public(gatewaytest.ExpectedStages(checked, "BODY", audit.StageReject)))},
		}},
		{"body against its schema", func() (int, string) {
			return gatewaytest.RequestID(e.Exchange(http.MethodPost, "/a/item", "application/json", "[]"))
		}, []expected{
			{"request.rejected", "VALIDATION", "reject", "bad_request", "write-a", http.StatusBadRequest, gatewaytest.Unrated(gatewaytest.Public(gatewaytest.ExpectedStages(admitted, "VALIDATION", audit.StageReject)))},
		}},
	}

	seenIDs := map[string]bool{}
	upgrade := ""
	for _, tc := range cases {
		status, requestID := tc.request()
		if requestID == "" {
			t.Fatalf("%s: no request ID", tc.name)
		}
		if tc.want == nil {
			upgrade = requestID // checked against the ingress summary below
			continue
		}
		if want := tc.want[len(tc.want)-1].status; status != want {
			t.Errorf("%s: response %d, want %d", tc.name, status, want)
		}
		events := e.EventsWhen(func(events []map[string]any) bool {
			n := 0
			for _, ev := range events {
				if ev["request_id"] == requestID {
					n++
				}
			}
			return n == len(tc.want)
		})
		var got []map[string]any
		for _, ev := range events {
			if ev["request_id"] == requestID {
				got = append(got, ev)
			}
		}
		if len(got) != len(tc.want) {
			t.Fatalf("%s: %d events, want %d: %v", tc.name, len(got), len(tc.want), got)
		}
		for i, want := range tc.want {
			ev := got[i]
			id, ok := ev["event_id"].(string)
			if !ok {
				t.Fatalf("%s: event_id %v is %T, want string", tc.name, ev["event_id"], ev["event_id"])
			}
			if ev["schema"] != float64(audit.EventSchema) || id == "" || seenIDs[id] {
				t.Errorf("%s: envelope schema %v event_id %q (repeated %v)", tc.name, ev["schema"], id, seenIDs[id])
			}
			seenIDs[id] = true
			if ev["kind"] != want.kind || ev["stage"] != want.stage || ev["decision"] != want.decision {
				t.Errorf("%s: event %v, want kind %s stage %s decision %s", tc.name, ev, want.kind, want.stage, want.decision)
			}
			code := ""
			if value, present := ev["error"]; present {
				text, ok := value.(string)
				if !ok {
					t.Fatalf("%s: error %v is %T, want string", tc.name, value, value)
				}
				code = text
			}
			if code != want.errorCode {
				t.Errorf("%s: error %q, want %q", tc.name, code, want.errorCode)
			}
			status := 0.0
			if value, present := ev["status"]; present {
				number, ok := value.(float64)
				if !ok {
					t.Fatalf("%s: status %v is %T, want float64", tc.name, value, value)
				}
				status = number
			}
			if int(status) != want.status {
				t.Errorf("%s: status %v, want %d", tc.name, ev["status"], want.status)
			}
			op := ""
			if value, present := ev["operation"]; present {
				text, ok := value.(string)
				if !ok {
					t.Fatalf("%s: operation %v is %T, want string", tc.name, value, value)
				}
				op = text
			}
			if op != want.operation {
				t.Errorf("%s: operation %q, want %q", tc.name, op, want.operation)
			}
			if want.stage != "INGRESS" && (ev["generation"] != g || ev["profile"] != policy.ProfileCore) {
				t.Errorf("%s: generation %v profile %v", tc.name, ev["generation"], ev["profile"])
			}
			if !gatewaytest.SameStages(ev["stages"], want.stages) {
				t.Errorf("%s: stages %v, want %v", tc.name, ev["stages"], want.stages)
			}
			if _, present := ev["subject"]; present {
				t.Errorf("%s: a public request carries subject %v", tc.name, ev["subject"])
			}
		}
	}
	// The refused upgrade is counted in the summary written at the stop, and
	// no record of its own exists once every queued record is written.
	if counts := e.IngressSummary(); counts["upgrade"] < 1 {
		t.Fatalf("ingress summary %v counts no refused upgrade", counts)
	}
	if ev := gatewaytest.RecordOf(e.AuditEvents(), []string{upgrade}); ev != nil {
		t.Fatalf("the refused upgrade has its own record: %v", ev)
	}
}

// Client-controlled values cannot inject records, leak credentials
// or grow a record without bound.
func TestEventsResistInjectionAndLeakage(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)

	token := "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJTRUNSRVQifQ.c2lnbmF0dXJl"
	long := "/a/" + strings.Repeat("x", 6000)
	requests := []string{
		"GET /a/x?access_token=" + token + " HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer " + token + "\r\nCookie: session=COOKIE-SECRET\r\n",
		"GET /a/%0A%7B%22kind%22:%22forged%22%7D HTTP/1.1\r\nHost: gw\r\n",
		"GET /a/%0D%0A%1B[31m%07 HTTP/1.1\r\nHost: gw\r\n",
		"GET /zzz/%22%5C%22 HTTP/1.1\r\nHost: gw\r\nAuthorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n",
		"GET " + long + " HTTP/1.1\r\nHost: gw\r\n",
		"GET /d HTTP/1.1\r\nHost: gw\r\nX-Request-Id: forged\r\nX-Gateway-Generation: forged\r\n",
	}
	for _, r := range requests {
		e.Raw(r + "Connection: close\r\n\r\n")
	}
	events := e.EventsWhen(func(events []map[string]any) bool {
		// The long path is refused at BIND: its signed assertion would exceed
		// the bound upstreams accept.
		return gatewaytest.CountKind(events, "request.rejected") >= 4 && gatewaytest.CountKind(events, "request.forwarded") == 1
	})

	raw, err := os.ReadFile(e.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	raw = audit.Content(raw)
	for i, secret := range []string{token, "eyJ", "COOKIE-SECRET", "QWxhZGRpbjpvcGVuIHNlc2FtZQ", "Bearer", "Basic", "access_token"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Errorf("audit log contains secret %d", i)
		}
	}
	for i, line := range bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n")) {
		for _, c := range line {
			if c < 0x20 || c == 0x7f {
				t.Fatalf("line %d holds raw control byte %#x", i, c)
			}
		}
		if len(line) > 2048 {
			t.Errorf("line %d is %d bytes", i, len(line))
		}
	}

	truncated := false
	for _, ev := range events {
		if ev["kind"] == "forged" {
			t.Fatal("a request created a forged record")
		}
		if ev["request_id"] == "forged" || ev["generation"] == "forged" {
			t.Fatalf("client header copied into the event: %v", ev)
		}
		if ev["path_truncated"] == true {
			path, ok := ev["path"].(string)
			if !ok {
				t.Fatalf("truncated path %v is %T, want string", ev["path"], ev["path"])
			}
			truncated = len(path) == audit.MaxLoggedPath
		}
	}
	if !truncated {
		t.Error("the long path was not truncated to the bound")
	}
	// The request with the token and the long path were admitted, so the
	// checks above cover forwarded requests too.
	e.AssertReceipts(1, 0, 0)
}
