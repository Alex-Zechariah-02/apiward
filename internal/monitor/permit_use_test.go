// Permission-use history across generations that withdraw and restore a permit.

package monitor

import (
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func permitGeneration(t *testing.T, granted bool) *compile.Generation {
	t.Helper()
	p := policy.Policy{
		SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "A", Dial: "127.0.0.1:9"}},
		APIs:      []policy.API{{ID: "a", Upstream: "A"}},
		Operations: []policy.Operation{
			{ID: "read", API: "a", Method: "GET", Target: "/read", Access: "allow", Auth: "required"},
		},
		Roles: []policy.Role{{ID: "clerk"}},
	}
	if granted {
		p.Permits = []policy.Permit{{Role: "clerk", Operation: "read"}}
	}
	g, err := compile.Compile(p, 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestPermitUseSurvivesTemporaryWithdrawal(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	permitted := permitGeneration(t, true)
	withdrawn := permitGeneration(t, false)
	o := New(time.Now(), 10, 1)
	o.SetPermitted(permitted)
	o.Record(audit.Event{Kind: audit.RequestForwarded, Roles: []string{"clerk"}, Operation: "read", Time: now})
	o.SetPermitted(withdrawn)
	o.SetPermitted(permitted)
	snapshot := o.PermitUseSnapshot(now)
	if _, ok := snapshot.Used[[2]string{"clerk", "read"}]; !ok {
		t.Fatalf("permit use after withdrawal and restoration: %+v", snapshot.Used)
	}
}
