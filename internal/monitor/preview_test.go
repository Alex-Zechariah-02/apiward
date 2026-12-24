// An impact preview refuses a request at the check the request handler would
// refuse it at.

package monitor

import (
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func TestPreviewDecisionOrder(t *testing.T) {
	t.Parallel()
	g, err := compile.Compile(policy.Policy{
		SchemaVersion: policy.LatestSchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "u", Dial: "127.0.0.1:9"}},
		APIs:      []policy.API{{ID: "a", Upstream: "u", AllowAddresses: []string{"10.0.0.0/8"}}},
		Roles:     []policy.Role{{ID: "READER"}},
		Operations: []policy.Operation{
			{ID: "shut", API: "a", Method: "GET", Target: "/shut", Access: "deny", Auth: "none"},
			{ID: "read", API: "a", Method: "GET", Target: "/read", Access: "allow", Auth: "required"},
		},
		Permits: []policy.Permit{{Role: "READER", Operation: "read"}},
	}, 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path, address, stage string
		roles                      []string
		want                       compile.Code
	}{
		{"address before access", "/shut", "192.0.2.1", "", nil, compile.CodeAddress},
		{"unreadable address", "/read", "", "", []string{"READER"}, compile.CodeAddress},
		{"access", "/shut", "10.0.0.1", "", nil, compile.CodeForbidden},
		{"blocked before role", "/read", "10.0.0.1", "blocked", nil, compile.CodeBlocked},
		{"role", "/read", "10.0.0.1", "", nil, compile.CodeForbidden},
		{"allowed", "/read", "10.0.0.1", "", []string{"READER"}, compile.CodeNone},
	} {
		event := Observed{
			RequestView:   RequestView{Method: "GET", ClientAddress: tc.address, Stage: tc.stage, Subject: new("cust-001")},
			assertedRoles: tc.roles, identityKnown: true, routingPath: tc.path,
		}
		decision := Refused
		if tc.want == compile.CodeNone {
			decision = Allowed
		}
		got, code, _, gap := PreviewDecision(g, event)
		if gap != GapNone || got != decision || code != tc.want.String() {
			t.Errorf("%s: %s %q (gap %d), want %s %q", tc.name, got, code, gap, decision, tc.want)
		}
	}
}
