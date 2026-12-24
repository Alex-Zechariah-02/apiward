// Audit-stage comparisons reject invalid evidence and preserve JSON value equality.

package gatewaytest

import (
	"math"
	"testing"
)

// A public operation may carry a per-address rate rule, so Public leaves the
// rate stage as the caller set it.
func TestPublicKeepsTheRateStage(t *testing.T) {
	t.Parallel()
	rated := Public(ExpectedStages([]string{"RATE"}, "", ""))
	if rated["JWT"] != "NA" || rated["RBAC"] != "NA" || rated["RATE"] != "PASS" {
		t.Fatalf("public rated stages: %v", rated)
	}
}

// Only the policy refusals of a summary count, not the ingress refusals, even
// when an ingress reason holds the key separator.
func TestSummaryRefusalsCountsPolicyKeys(t *testing.T) {
	t.Parallel()
	events := []map[string]any{{"kind": "audit.ingress_summary", "counts": map[string]any{
		"JWT/invalid_signature/list-orders": 2.0,
		"RATE/limited/list-orders":          4.0,
		"a/b":                               8.0,
		"connect":                           16.0,
	}}}
	if got := SummaryRefusals(t, events); got != 6 {
		t.Fatalf("%d policy refusals, want 6", got)
	}
}

func TestSameStagesRejectsUnencodableValues(t *testing.T) {
	t.Parallel()
	valid := map[string]any{"step": "pass"}
	invalid := map[string]any{"step": math.Inf(1)}
	for _, scenario := range []struct {
		name  string
		got   any
		want  map[string]any
		equal bool
	}{
		{"matching", valid, valid, true},
		{"different", valid, map[string]any{"step": "refused"}, false},
		{"wire numbers", map[string]any{"step": 1}, map[string]any{"step": float64(1)}, true},
		{"invalid actual", math.NaN(), valid, false},
		{"invalid expectation", valid, invalid, false},
		{"both invalid", math.NaN(), invalid, false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			if got := SameStages(scenario.got, scenario.want); got != scenario.equal {
				t.Fatalf("comparison returned %t, want %t", got, scenario.equal)
			}
		})
	}
}
