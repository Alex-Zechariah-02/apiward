// Validation and schema keywords through the gateway.

package integration

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/testfixture"
)

func sha256Hex(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

// Every invalid write is refused before the fixture: no receipt anywhere, no
// state change, and an event at the stage that refused it. Valid writes,
// including boundary values, reach the intended fixture with the exact bytes
// sent.
func TestValidationThroughGateway(t *testing.T) {
	t.Parallel()
	e, fixtures := newFixtureEnv(t)
	orders, inventory := fixtures["orders"], fixtures["inventory"]
	customer := "Authorization: Bearer " + gatewaytest.Issuer.TokenFor(t, "cust-001") + "\r\n"
	staff := "Authorization: Bearer " + gatewaytest.Issuer.TokenFor(t, "staff-01") + "\r\n"

	request := func(method, path, credential, headers, body string) string {
		return fmt.Sprintf("%s %s HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n%s%sContent-Length: %d\r\n\r\n%s",
			method, path, credential, headers, len(body), body)
	}
	create := func(headers, body string) string { return request("POST", "/orders", customer, headers, body) }
	delta := func(change int) string { return fmt.Sprintf(`{"delta":%d}`, change) }
	adjust := func(body string) string {
		return request("PATCH", "/inventory/items/ITM-001", staff, "Content-Type: application/json\r\n", body)
	}
	jsonType := "Content-Type: application/json\r\n"
	order := func(fields string) string {
		return create(jsonType, `{"customer":"cust-001","item":"ITM-001",`+fields+`}`)
	}

	refused := []struct {
		name, request string
		halfClose     bool
		status        int
		stage, reason string
		code          string
	}{
		{"malformed JSON", create(jsonType, `{"cu`), false, http.StatusBadRequest, "BODY", "malformed_json", "bad_request"},
		{"empty body", create(jsonType, ``), false, http.StatusBadRequest, "BODY", "malformed_json", "bad_request"},
		{"truncated body", strings.Replace(create(jsonType, `{"customer":"cust-001"`), "Content-Length: 22", "Content-Length: 60", 1), true, http.StatusBadRequest, "INGRESS", "read_failed", "bad_request"},
		{"second JSON value", order(`"quantity":1}{"quantity":40`), false, http.StatusBadRequest, "BODY", "trailing_data", "bad_request"},
		{"trailing text", create(jsonType, `{"customer":"cust-001","item":"ITM-001","quantity":1} x`), false, http.StatusBadRequest, "BODY", "trailing_data", "bad_request"},
		{"invalid UTF-8", create(jsonType, "{\"customer\":\"cust-001\xff\",\"item\":\"ITM-001\",\"quantity\":1}"), false, http.StatusBadRequest, "BODY", "invalid_encoding", "bad_request"},
		{"lone surrogate", order(`"quantity":1,"x":"\ud800"`), false, http.StatusBadRequest, "BODY", "invalid_encoding", "bad_request"},
		{"repeated member", order(`"quantity":1,"quantity":40`), false, http.StatusBadRequest, "BODY", "duplicate_member", "bad_request"},
		{"nesting above the bound", create(jsonType, strings.Repeat(`{"a":`, 17)+"1"+strings.Repeat("}", 17)), false, http.StatusBadRequest, "BODY", "limit_exceeded", "bad_request"},
		{"unbounded number", order(`"quantity":1e1000`), false, http.StatusBadRequest, "BODY", "number_not_comparable", "bad_request"},
		{"no media type", create("", `{"customer":"cust-001","item":"ITM-001","quantity":1}`), false, http.StatusUnsupportedMediaType, "BODY", "media_type", "unsupported_media_type"},
		{"text media type", create("Content-Type: text/plain\r\n", `{}`), false, http.StatusUnsupportedMediaType, "BODY", "media_type", "unsupported_media_type"},
		{"other charset", create("Content-Type: application/json; charset=iso-8859-1\r\n", `{}`), false, http.StatusUnsupportedMediaType, "BODY", "media_type", "unsupported_media_type"},
		{"unknown parameter", create("Content-Type: application/json; v=2\r\n", `{}`), false, http.StatusUnsupportedMediaType, "BODY", "media_type", "unsupported_media_type"},
		{"malformed media type", create("Content-Type: application/json;;\r\n", `{}`), false, http.StatusUnsupportedMediaType, "BODY", "media_type", "unsupported_media_type"},
		{"two media types", create(jsonType+jsonType, `{}`), false, http.StatusUnsupportedMediaType, "BODY", "media_type", "unsupported_media_type"},
		{"declared length above the limit", create(jsonType, strings.Repeat(" ", 1025)), false, http.StatusRequestEntityTooLarge, "BODY", "too_large", "payload_too_large"},
		{"chunked body above the limit", "POST /orders HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n" + customer + jsonType +
			"Transfer-Encoding: chunked\r\n\r\n401\r\n" + strings.Repeat(" ", 1025) + "\r\n0\r\n\r\n", false, http.StatusRequestEntityTooLarge, "BODY", "too_large", "payload_too_large"},
		{"missing field", create(jsonType, `{"customer":"cust-001","quantity":1}`), false, http.StatusBadRequest, "VALIDATION", "schema_mismatch", "bad_request"},
		{"extra field", order(`"quantity":1,"price":0`), false, http.StatusBadRequest, "VALIDATION", "schema_mismatch", "bad_request"},
		{"quantity as text", order(`"quantity":"1"`), false, http.StatusBadRequest, "VALIDATION", "schema_mismatch", "bad_request"},
		{"fractional quantity", order(`"quantity":1.5`), false, http.StatusBadRequest, "VALIDATION", "schema_mismatch", "bad_request"},
		{"null quantity", order(`"quantity":null`), false, http.StatusBadRequest, "VALIDATION", "schema_mismatch", "bad_request"},
		{"object as customer", create(jsonType, `{"customer":{"id":"cust-001"},"item":"ITM-001","quantity":1}`), false, http.StatusBadRequest, "VALIDATION", "schema_mismatch", "bad_request"},
		{"empty customer", create(jsonType, `{"customer":"","item":"ITM-001","quantity":1}`), false, http.StatusBadRequest, "VALIDATION", "schema_mismatch", "bad_request"},
		{"customer above the length bound", create(jsonType, `{"customer":"`+strings.Repeat("c", 65)+`","item":"ITM-001","quantity":1}`), false, http.StatusBadRequest, "VALIDATION", "schema_mismatch", "bad_request"},
		{"array root", create(jsonType, `[{"customer":"cust-001","item":"ITM-001","quantity":1}]`), false, http.StatusBadRequest, "VALIDATION", "schema_mismatch", "bad_request"},
		{"null root", create(jsonType, `null`), false, http.StatusBadRequest, "VALIDATION", "schema_mismatch", "bad_request"},
		{"string root", create(jsonType, `"order"`), false, http.StatusBadRequest, "VALIDATION", "schema_mismatch", "bad_request"},
		{"empty object", create(jsonType, `{}`), false, http.StatusBadRequest, "VALIDATION", "schema_mismatch", "bad_request"},
		{"delta above the range", adjust(delta(testfixture.MaxAdjustment + 1)), false, http.StatusBadRequest, "VALIDATION", "schema_mismatch", "bad_request"},
		{"delta below the range", adjust(delta(-testfixture.MaxAdjustment - 1)), false, http.StatusBadRequest, "VALIDATION", "schema_mismatch", "bad_request"},
		{"body on a bodyless operation", request("GET", "/orders", staff, jsonType, `{}`), false, http.StatusBadRequest, "BODY", "unexpected_body", "bad_request"},
	}
	states := map[string]string{"orders": orders.State().SHA256, "inventory": inventory.State().SHA256}
	for _, tc := range refused {
		status, body := e.RawExchange(tc.request, tc.halfClose)
		var reply struct {
			Error     string `json:"error"`
			RequestID string `json:"request_id"`
		}
		err := json.Unmarshal([]byte(body), &reply)
		if err != nil || status != tc.status || reply.Error != tc.code {
			t.Errorf("%s: status %d error %q (%v), want %d %q (%s)", tc.name, status, reply.Error, err, tc.status, tc.code, body)
			continue
		}
		// A failed read is counted at ingress without a record of its own
		// (TestInterruptedBodiesAreNeverForwarded checks the count).
		if tc.stage != "INGRESS" {
			if events := e.RequestEvents(reply.RequestID, 1); len(events) != 1 || events[0]["kind"] != audit.RequestRejected || events[0]["stage"] != tc.stage || events[0]["reason"] != tc.reason {
				t.Errorf("%s: events %v, want a %s rejection with reason %s", tc.name, events, tc.stage, tc.reason)
			}
		}
		// The client sees only the code, never the input or the validator's
		// message.
		if strings.Contains(body, "cust-001") || strings.Contains(body, "quantity") || strings.Contains(body, "schema") {
			t.Errorf("%s: reply %s echoes input or validator detail", tc.name, body)
		}
	}
	for name, n := range gatewaytest.ReceiptCounts(fixtures) {
		if n != 0 {
			t.Errorf("fixture %s received %d refused requests", name, n)
		}
	}
	if orders.State().SHA256 != states["orders"] || inventory.State().SHA256 != states["inventory"] {
		t.Fatal("a refused request changed fixture state")
	}

	// Accepted requests: the fixture receives exactly the bytes sent, with a
	// matching Content-Length, and runs the operation.
	accepted := []struct {
		name, request, body, fixture, effect string
		status                               int
	}{
		{"valid order", "", `{"customer":"cust-001","item":"ITM-002","quantity":2}`, "orders", "created ORD-1004", http.StatusCreated},
		{"layout and charset kept", "charset", "{ \"customer\" : \"cust-001\",\n \"item\":\"ITM-003\", \"quantity\" : 1 }\n", "orders", "created ORD-1005", http.StatusCreated},
		// Forwarded: the fixture's own ownership rule then refuses it.
		{"customer at the length bound", "", `{"customer":"` + strings.Repeat("c", 64) + `","item":"ITM-001","quantity":1}`, "orders", "", http.StatusForbidden},
		{"delta at the upper bound", "adjust", delta(testfixture.MaxAdjustment), "inventory", fmt.Sprintf("ITM-001 stock 40->%d", 40+testfixture.MaxAdjustment), http.StatusOK},
		{"delta at the lower bound", "adjust", delta(-testfixture.MaxAdjustment), "inventory", fmt.Sprintf("ITM-001 stock %d->40", 40+testfixture.MaxAdjustment), http.StatusOK},
	}
	for _, tc := range accepted {
		var raw string
		switch tc.request {
		case "adjust":
			raw = adjust(tc.body)
		case "charset":
			raw = create("Content-Type: Application/JSON; Charset=UTF-8\r\n", tc.body)
		default:
			raw = create(jsonType, tc.body)
		}
		status, reply := e.RawExchange(raw, false)
		target := fixtures[tc.fixture]
		receipts := target.Receipts()
		if status != tc.status || len(receipts) == 0 {
			t.Fatalf("%s: status %d (%s), %d receipts", tc.name, status, reply, len(receipts))
		}
		last := receipts[len(receipts)-1]
		if last.BodySHA256 != sha256Hex(tc.body) || last.BodyBytes != len(tc.body) || last.Effect != tc.effect {
			t.Errorf("%s: fixture received %d bytes %s effect %q, want %d bytes %s effect %q",
				tc.name, last.BodyBytes, last.BodySHA256, last.Effect, len(tc.body), sha256Hex(tc.body), tc.effect)
		}
	}
	if counts := gatewaytest.ReceiptCounts(fixtures); counts["orders"] != 3 || counts["inventory"] != 2 || counts["reports"] != 0 {
		t.Fatalf("receipts %v, want orders 3, inventory 2", counts)
	}
}

// Enumerations, ranges, lengths, null unions, nested objects and declared
// headers behave as the schema states, with the valid boundary admitted; the
// decoder limits hold at their bounds.
func TestSchemaKeywordsThroughGateway(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.KeywordPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)

	key := "Idempotency-Key: k-123456\r\n"
	item := func(headers, body string) string {
		return fmt.Sprintf("POST /a/item HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nContent-Type: application/json\r\n%sContent-Length: %d\r\n\r\n%s", headers, len(body), body)
	}
	cases := []struct {
		name, request string
		status        int
		reason        string
	}{
		{"valid", item(key, `{"kind":"alpha","count":1}`), http.StatusOK, ""},
		{"all fields at their bounds", item(key+"X-Mode: fast\r\n", `{"kind":"beta","count":5,"note":"12345678","meta":{"tag":false}}`), http.StatusOK, ""},
		{"null where allowed", item(key, `{"kind":"alpha","count":3,"note":null}`), http.StatusOK, ""},
		{"integer written with a fraction", item(key, `{"kind":"alpha","count":2.0}`), http.StatusOK, ""},
		{"header name in another case", item("idempotency-KEY: k-123456\r\n", `{"kind":"alpha","count":1}`), http.StatusOK, ""},
		{"value outside the enumeration", item(key, `{"kind":"gamma","count":1}`), http.StatusBadRequest, "schema_mismatch"},
		{"enumeration in another case", item(key, `{"kind":"Alpha","count":1}`), http.StatusBadRequest, "schema_mismatch"},
		{"count below the range", item(key, `{"kind":"alpha","count":0}`), http.StatusBadRequest, "schema_mismatch"},
		{"count above the range", item(key, `{"kind":"alpha","count":6}`), http.StatusBadRequest, "schema_mismatch"},
		{"count as boolean", item(key, `{"kind":"alpha","count":true}`), http.StatusBadRequest, "schema_mismatch"},
		{"note above the length bound", item(key, `{"kind":"alpha","count":1,"note":"123456789"}`), http.StatusBadRequest, "schema_mismatch"},
		{"note as number", item(key, `{"kind":"alpha","count":1,"note":7}`), http.StatusBadRequest, "schema_mismatch"},
		{"nested unknown field", item(key, `{"kind":"alpha","count":1,"meta":{"tag":true,"x":1}}`), http.StatusBadRequest, "schema_mismatch"},
		{"nested wrong type", item(key, `{"kind":"alpha","count":1,"meta":{"tag":"yes"}}`), http.StatusBadRequest, "schema_mismatch"},
		{"missing required header", item("", `{"kind":"alpha","count":1}`), http.StatusBadRequest, "header_mismatch"},
		{"header below the length bound", item("Idempotency-Key: short\r\n", `{"kind":"alpha","count":1}`), http.StatusBadRequest, "header_mismatch"},
		{"header outside its enumeration", item(key+"X-Mode: slow\r\n", `{"kind":"alpha","count":1}`), http.StatusBadRequest, "header_mismatch"},
		{"repeated declared header", item(key+key, `{"kind":"alpha","count":1}`), http.StatusBadRequest, "repeated_header"},
		{"header-only operation without the header", "GET /a/probe HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n\r\n", http.StatusBadRequest, "header_mismatch"},
		{"header-only operation", "GET /a/probe HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nX-Probe: on\r\n\r\n", http.StatusOK, ""},
		{"values at the decoder bound", bulk(policy.MaxJSONValues - 1), http.StatusOK, ""},
		{"values above the decoder bound", bulk(policy.MaxJSONValues), http.StatusBadRequest, "limit_exceeded"},
	}
	forwarded := 0
	for _, tc := range cases {
		status, body := e.RawExchange(tc.request, false)
		if status != tc.status {
			t.Errorf("%s: status %d, want %d (%s)", tc.name, status, tc.status, body)
			continue
		}
		if tc.status == http.StatusOK {
			forwarded++
			continue
		}
		_, id := gatewaytest.RequestID(gatewaytest.Reply{StatusCode: status}, body)
		if events := e.RequestEvents(id, 1); len(events) != 1 || events[0]["reason"] != tc.reason {
			t.Errorf("%s: events %v, want reason %s", tc.name, events, tc.reason)
		}
	}
	e.AssertReceipts(forwarded, 0, 0)
}
