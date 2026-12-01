// Condition checks: the first refusal does not depend on map order.

package compile

import (
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// With collisions on two targets, every compilation refuses the same one
// first: map order must not choose which refusal the operator sees.
func TestFirstCollisionIsStable(t *testing.T) {
	t.Parallel()
	v2 := &policy.When{Headers: []policy.HeaderCondition{{Name: "X-Version", Value: "2"}}}
	p := policy.Policy{SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "u", Dial: "127.0.0.1:9000"}},
		APIs:      []policy.API{{ID: "a", Upstream: "u"}}}
	for _, target := range []string{"/x", "/y"} {
		for _, id := range []string{"", ".v2", ".v2b"} {
			op := policy.Operation{ID: "a" + target[1:] + id, API: "a", Method: "GET", Target: target, Access: "allow", Auth: "required"}
			if id != "" {
				op.When = v2
			}
			p.Operations = append(p.Operations, op)
		}
	}
	_, first := Compile(p, 1, time.Time{}, policy.Limits{})
	if first == nil {
		t.Fatal("two collisions compiled")
	}
	for range 50 {
		if _, err := Compile(p, 1, time.Time{}, policy.Limits{}); err == nil || err.Error() != first.Error() {
			t.Fatalf("refusal %v, earlier %v", err, first)
		}
	}
}
