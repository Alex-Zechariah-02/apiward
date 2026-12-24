// Requests that an impact preview cannot decide again, and why.

package monitor

import (
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func TestPreviewDecisionNamesItsGap(t *testing.T) {
	t.Parallel()
	g, err := compile.Compile(policy.Policy{
		SchemaVersion: policy.LatestSchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "u", Dial: "127.0.0.1:9"}},
		APIs:      []policy.API{{ID: "a", Upstream: "u"}, {ID: "browser", Upstream: "u", CORS: &policy.CORS{Origins: []string{"https://shop.example.com"}, Methods: []string{"GET"}}}},
		Roles:     []policy.Role{{ID: "READER"}},
		Operations: []policy.Operation{
			{ID: "read", API: "a", Method: "GET", Target: "/read", Access: "allow", Auth: "required"},
			{ID: "items", API: "browser", Method: "GET", Target: "/items", Access: "allow", Auth: "none"},
			{ID: "tenant", API: "a", Method: "GET", Target: "/tenant", Access: "allow", Auth: "none", When: &policy.When{Hosts: []string{"tenant.example"}}},
		},
		Permits: []policy.Permit{{Role: "READER", Operation: "read"}},
	}, 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		method, path string
		preflight    bool
		want         Gap
	}{
		"sign-in never checked":        {"GET", "/read", false, GapIdentity},
		"conditioned on a host":        {"GET", "/tenant", false, GapRequest},
		"preflight":                    {"OPTIONS", "/items", true, GapRequest},
		"plain OPTIONS":                {"OPTIONS", "/items", false, GapNone},
		"preflight, no browser access": {"OPTIONS", "/read", true, GapNone},
		"no such path":                 {"GET", "/other", false, GapNone},
	} {
		event := Observed{RequestView: RequestView{Method: tc.method, ClientAddress: "192.0.2.1"}, routingPath: tc.path, preflight: tc.preflight}
		if _, _, _, gap := PreviewDecision(g, event); gap != tc.want {
			t.Errorf("%s: gap %d, want %d", name, gap, tc.want)
		}
	}
}
