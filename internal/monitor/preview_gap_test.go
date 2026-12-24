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
		APIs:      []policy.API{{ID: "a", Upstream: "u"}},
		Roles:     []policy.Role{{ID: "READER"}},
		Operations: []policy.Operation{
			{ID: "read", API: "a", Method: "GET", Target: "/read", Access: "allow", Auth: "required"},
			{ID: "tenant", API: "a", Method: "GET", Target: "/tenant", Access: "allow", Auth: "none", When: &policy.When{Hosts: []string{"tenant.example"}}},
		},
		Permits: []policy.Permit{{Role: "READER", Operation: "read"}},
	}, 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		path, code string
		want       Gap
	}{
		"sign-in never checked": {"/read", "", GapIdentity},
		"conditioned on a host": {"/tenant", "", GapRequest},
		"preflight":             {"/read", compile.CodePreflight.String(), GapRequest},
		"refused preflight":     {"/read", compile.CodeCORS.String(), GapRequest},
		"no such path":          {"/other", "", GapNone},
	} {
		event := Observed{RequestView: RequestView{Method: "GET", ClientAddress: "192.0.2.1", Code: OptionalString(tc.code)}, routingPath: tc.path}
		if _, _, _, gap := PreviewDecision(g, event); gap != tc.want {
			t.Errorf("%s: gap %d, want %d", name, gap, tc.want)
		}
	}
}
