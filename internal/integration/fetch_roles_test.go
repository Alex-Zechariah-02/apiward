// Fetch roles taken only from verified tokens.

package integration

import (
	"net/http"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/issuertest"
)

func TestFetchRolesOnlyFromVerifiedToken(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	for _, tc := range []struct {
		subject   string
		roles     any
		status    int
		forwarded string
	}{
		{"alice", nil, http.StatusForbidden, ""},
		{"outside-policy-membership", []string{"WRITER", "UNKNOWN"}, http.StatusOK, "WRITER"},
		{"alice", []string{"READER"}, http.StatusForbidden, ""},
		{"bob", []string{"WRITER", "READER", "WRITER"}, http.StatusOK, "READER,WRITER"},
		{"outside-policy-membership", []string{"UNKNOWN"}, http.StatusForbidden, ""},
	} {
		claims := issuertest.Changed(issuertest.ValidClaims(tc.subject), map[string]any{"roles": tc.roles})
		resp, body := e.Exchange("POST", "/a/item", "application/json", `{"n":1}`, "Authorization", "Bearer "+gatewaytest.Issuer.Token(t, claims), "X-Gateway-Roles", "WRITER")
		if resp.StatusCode != tc.status {
			t.Errorf("%s %v: %d %s", tc.subject, tc.roles, resp.StatusCode, body)
			continue
		}
		if tc.status == http.StatusOK {
			receipts := e.A.Receipts()
			if receipts[len(receipts)-1].Headers.Get("X-Gateway-Roles") != tc.forwarded {
				t.Errorf("forwarded roles: %+v", receipts[len(receipts)-1])
			}
		}
	}
	e.AssertReceipts(2, 0, 0)
	droppedUnknown := func(events []map[string]any) bool {
		for _, event := range events {
			if event["subject"] != "outside-policy-membership" {
				continue
			}
			roles, ok := event["ignored_roles"].([]any)
			if !ok {
				t.Fatalf("ignored_roles: %v", event)
			}
			if slices.Contains(roles, any("UNKNOWN")) {
				return true
			}
		}
		return false
	}
	if !droppedUnknown(e.EventsWhen(droppedUnknown)) {
		t.Fatal("the dropped UNKNOWN role was not recorded")
	}
}
