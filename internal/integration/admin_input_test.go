// Admin API input bounds and allowed operations.

package integration

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// Bodies are bounded and strictly decoded, and
// refused input never reaches a reply or an event unescaped.
func TestAdminInputBounds(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	e.Interruptible = true // assertAbsent stops it gracefully
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	before := e.Status()
	key := 0
	put := func(path, body string, header ...string) (int, string) {
		key++
		header = append([]string{"If-Match", `"r1"`, "Idempotency-Key", fmt.Sprintf("input-bounds-%04d", key)}, header...)
		method := http.MethodPut
		if path == "/admin/candidates" {
			method = http.MethodPost
		}
		code, reply, _ := e.HarnessCall(method, path, body, header...)
		return code, reply
	}
	cases := []struct {
		name, path, body string
		header           []string
		want             int
	}{
		{"oversized", "/admin/blocked-accounts/x", `{"reason":"` + strings.Repeat("R", 5000) + `"}`, nil, http.StatusRequestEntityTooLarge},
		{"text body", "/admin/blocked-accounts/x", `{"reason":"test containment"}`, []string{"Content-Type", "text/plain"}, http.StatusUnsupportedMediaType},
		{"repeated member", "/admin/blocked-accounts/x", `{"reason":"x","reason":"y"}`, nil, http.StatusBadRequest},
		{"case variant", "/admin/blocked-accounts/x", `{"Reason":"x"}`, nil, http.StatusBadRequest},
		{"unknown field", "/admin/blocked-accounts/x", `{"status":"active","roles":[],"admin":true}`, nil, http.StatusBadRequest},
		{"trailing data", "/admin/blocked-accounts/x", `{"reason":"test containment"} {}`, nil, http.StatusBadRequest},
		{"wrong type", "/admin/blocked-accounts/x", `{"reason":["WRITER"]}`, nil, http.StatusBadRequest},
		{"control character in id", "/admin/blocked-accounts/a%0Ab", `{"reason":"test containment"}`, nil, http.StatusBadRequest},
		{"overlong id", "/admin/blocked-accounts/" + strings.Repeat("s", policy.MaxSubjectLength+1), `{"reason":"test containment"}`, nil, http.StatusBadRequest},
		{"malformed If-Match", "/admin/candidates", `{"policy":{}}`, []string{"If-Match", `W/"r1"`}, http.StatusBadRequest},
		{"short idempotency key", "/admin/blocked-accounts/x", `{"reason":"test containment"}`, []string{"Idempotency-Key", "short"}, http.StatusBadRequest},
		{"invalid idempotency key", "/admin/blocked-accounts/x", `{"reason":"test containment"}`, []string{"Idempotency-Key", "has spaces in it ok?"}, http.StatusBadRequest},
	}
	for _, tc := range cases {
		if code, _ := put(tc.path, tc.body, tc.header...); code != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, code, tc.want)
		}
	}
	code, _, _ := e.HarnessCall(http.MethodPost, "/admin/candidates", `{"policy":{}}`, "Idempotency-Key", "input-bounds-no-if-match")
	if code != http.StatusPreconditionRequired {
		t.Errorf("no If-Match: %d", code)
	}

	// Secret-looking input is neither echoed nor recorded.
	privateKey := "-----BEGIN PRIVATE KEY-----MIIEvQIBADANBgkqhkiG9w0BAQEFAASC-----END PRIVATE KEY-----"
	token := gatewaytest.Issuer.TokenFor(t, "alice")
	if code, reply := put("/admin/blocked-accounts/x", `{"status":"active","roles":[],"key":"`+privateKey+`"}`); code != http.StatusBadRequest {
		t.Errorf("unknown field holding a key: %d", code)
	} else if strings.Contains(reply, privateKey) || strings.Contains(reply, token) {
		t.Errorf("the refusal returned a secret: %s", reply)
	}
	e.Login(gatewaytest.HarnessAdmin, token)
	// The forged subject goes in a valid session to a route that exists, so
	// the handler reads it and refuses it as an invalid subject.
	if code, _ := put("/admin/blocked-accounts/x%0A%7B%22kind%22%3A%22forged%22%7D", `{"reason":"forged record"}`); code != http.StatusBadRequest {
		t.Fatalf("forged subject: %d, want 400 from the handler", code)
	}
	if after := e.Status(); after.Revision != before.Revision || after.Generation != before.Generation {
		t.Fatalf("refused input changed the state: %+v", after)
	}
	for _, ev := range e.AuditEvents() { // fails on any line that is not one JSON record
		if ev["kind"] == "forged" {
			t.Fatal("an injected record appeared in the audit log")
		}
	}
	e.Shutdown()
	assertAbsent(t, e, "BEGIN PRIVATE KEY", token)
}

// Only the implemented administration operations exist. No route
// other than the confirmed-activation lifecycle activates a policy: the
// override route takes typed override requests only, and refuses a whole
// policy. No recommendation route answers as if it worked.
func TestOnlyVersionOperationsExist(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	before := e.Status()
	probes := []struct{ method, path string }{
		{http.MethodPost, "/admin/candidates/1/activate"}, {http.MethodPost, "/admin/candidates/1/confirm"},
		{http.MethodPut, "/admin/candidates/1"}, {http.MethodPost, "/admin/confirm"},
		{http.MethodPost, "/admin/rollback"}, {http.MethodPost, "/admin/cpa/confirm"}, {http.MethodPost, "/admin/tpo"},
		{http.MethodPut, "/admin/overrides/1"}, {http.MethodPatch, "/admin/overrides/1"}, {http.MethodGet, "/admin/spa"},
		{http.MethodPost, "/admin/recommendations"}, {http.MethodPost, "/admin/backup"}, {http.MethodPost, "/admin/restore"},
		{http.MethodPut, "/admin/policy"}, {http.MethodPost, "/admin/policy"}, {http.MethodPost, "/admin/revisions"},
		{http.MethodPut, "/admin/roles/READER"}, {http.MethodPost, "/admin/permits"}, {http.MethodPost, "/admin/admins"},
		{http.MethodPost, "/admin/install"}, {http.MethodPost, "/publish"}, {http.MethodPost, "/test/publish"},
		{http.MethodPost, "/load"}, {http.MethodGet, "/config/"},
	}
	policy := string(gatewaytest.MustJSON(map[string]any{"policy": e.ProtectedPolicy()}))
	for _, probe := range probes {
		code, _, _ := e.HarnessCall(probe.method, probe.path, policy, "If-Match", `"r1"`, "Idempotency-Key", "future-route-probe-1")
		if code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: %d", probe.method, probe.path, code)
		}
	}
	if code, body, _ := e.HarnessCall(http.MethodPost, "/admin/overrides", policy, "If-Match", `"r1"`, "Idempotency-Key", "future-route-probe-2"); code != http.StatusBadRequest ||
		!strings.Contains(body, "bad_request") {
		t.Errorf("a whole policy sent as an override: %d %s", code, body)
	}
	if after := e.Status(); after.Generation != before.Generation {
		t.Fatalf("a probe changed the generation: %+v", after)
	}
}
