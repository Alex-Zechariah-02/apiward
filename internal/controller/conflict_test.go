// Override conflicts with a candidate policy.

package controller

import (
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// A candidate conflicts with an active override when it changes the
// override's own target, the operation it applies to or, for a permit, the
// role, or when it adds, moves or removes a more specific operation inside
// the override's path prefix. Anything else may proceed with the override in
// place.
func TestOverrideConflictWithCandidate(t *testing.T) {
	before := storetest.Protected()
	operation := func(p *policy.Policy, id string) int {
		i := slices.IndexFunc(p.Operations, func(op policy.Operation) bool { return op.ID == id })
		if i < 0 {
			t.Fatalf("operation %s not in policy", id)
		}
		return i
	}
	role := func(p *policy.Policy, id string) int {
		i := slices.IndexFunc(p.Roles, func(r policy.Role) bool { return r.ID == id })
		if i < 0 {
			t.Fatalf("role %s not in policy", id)
		}
		return i
	}
	before.Operations[operation(&before, "read-a")].Rate = storetest.Rate(4, 60)
	overrides := []store.Override{
		{ID: 3, Type: store.OverrideException, Control: store.ControlPermit, Role: "READER", Operation: "write-a", Target: "permit:READER:write-a"},
		{ID: 4, Type: store.OverrideContainment, Control: store.ControlOperation, Operation: "read-b", Target: "operation:read-b"},
		{ID: 5, Type: store.OverrideException, Control: store.ControlRate, Operation: "read-a", Count: 9, Target: "rate:read-a"},
	}
	change := func(edit func(p *policy.Policy)) policy.Policy {
		p := before
		p.Operations = slices.Clone(before.Operations)
		p.Permits = slices.Clone(before.Permits)
		p.Roles = slices.Clone(before.Roles)
		edit(&p)
		return p
	}
	cases := []struct {
		name string
		edit func(p *policy.Policy)
		want int64 // conflicting override, 0 for none
	}{
		{"same permit granted permanently", func(p *policy.Policy) {
			p.Permits = append(p.Permits, policy.Permit{Role: "READER", Operation: "write-a"})
		}, 3},
		{"role of a permit override removed", func(p *policy.Policy) {
			i := role(p, "READER")
			p.Roles = slices.Delete(p.Roles, i, i+1)
			p.Permits = slices.DeleteFunc(p.Permits, func(x policy.Permit) bool { return x.Role == "READER" })
		}, 3},
		{"operation of a permit override changed", func(p *policy.Policy) {
			p.Operations[operation(p, "write-a")].Body = storetest.JSONBody(512, storetest.AnyObject)
		}, 3},
		{"operation of a permit override removed", func(p *policy.Policy) {
			i := operation(p, "write-a")
			p.Operations = slices.Delete(p.Operations, i, i+1)
			p.Permits = slices.DeleteFunc(p.Permits, func(x policy.Permit) bool { return x.Operation == "write-a" })
		}, 3},
		{"rate count changed", func(p *policy.Policy) { p.Operations[operation(p, "read-a")].Rate = storetest.Rate(6, 60) }, 5},
		{"rate rule removed", func(p *policy.Policy) { p.Operations[operation(p, "read-a")].Rate = nil }, 5},
		{"rate window changed", func(p *policy.Policy) { p.Operations[operation(p, "read-a")].Rate = storetest.Rate(4, 120) }, 5},
		{"contained operation re-routed", func(p *policy.Policy) { p.Operations[operation(p, "read-b")].Target = "/c/*" }, 4},
		{"contained operation denied permanently", func(p *policy.Policy) { p.Operations[operation(p, "read-b")].Access = "deny" }, 4},
		{"more specific operation added inside a contained prefix", func(p *policy.Policy) {
			p.Operations = append(p.Operations, policy.Operation{ID: "special-b", API: "b", Method: "GET", Target: "/b/special", Access: "allow", Auth: "none"})
		}, 4},
		{"more specific prefix added inside an overridden prefix, other method", func(p *policy.Policy) {
			p.Operations = append(p.Operations, policy.Operation{ID: "deep-a", API: "a", Method: "DELETE", Target: "/a/deep/*", Access: "allow", Auth: "none"})
		}, 5},
		{"unrelated permit added", func(p *policy.Policy) {
			p.Permits = append(p.Permits, policy.Permit{Role: "WRITER", Operation: "read-b"})
		}, 0},
		{"unrelated permit removed", func(p *policy.Policy) {
			p.Permits = slices.DeleteFunc(p.Permits, func(x policy.Permit) bool { return x == policy.Permit{Role: "WRITER", Operation: "read-a"} })
		}, 0},
		{"unrelated operation re-routed outside every prefix", func(p *policy.Policy) { p.Operations[operation(p, "denied")].Target = "/dd" }, 0},
		{"unrelated operation re-routed into a contained prefix", func(p *policy.Policy) { p.Operations[operation(p, "denied")].Target = "/b/moved" }, 4},
		{"rate rule added to an overridden operation, an independent control", func(p *policy.Policy) {
			p.Operations[operation(p, "write-a")].Rate = storetest.Rate(9, 60)
		}, 0},
		{"less specific operation added above an overridden prefix", func(p *policy.Policy) {
			p.Operations = append(p.Operations, policy.Operation{ID: "all", API: "d", Method: "GET", Target: "/*", Access: "allow", Auth: "none"})
		}, 0},
		{"operation added beside a prefix, outside it", func(p *policy.Policy) {
			p.Operations = append(p.Operations, policy.Operation{ID: "bee", API: "b", Method: "GET", Target: "/bee", Access: "allow", Auth: "none"})
		}, 0},
		{"unrelated role added", func(p *policy.Policy) { p.Roles = append(p.Roles, policy.Role{ID: "OTHER"}) }, 0},
		{"nothing changed", func(p *policy.Policy) {}, 0},
	}
	for _, c := range cases {
		got, err := overrideConflict(before, change(c.edit), overrides)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case c.want == 0 && got != nil:
			t.Errorf("%s: conflicts with override %d", c.name, got.ID)
		case c.want != 0 && (got == nil || got.ID != c.want):
			t.Errorf("%s: %v, want override %d", c.name, got, c.want)
		}
	}
	if compile.Narrows("/a/item", "/a/item/x") || !compile.Narrows("/a/*", "/a/x") || compile.Narrows("/a/*", "/a/") || compile.Narrows("/a/*", "/ab") || !compile.Narrows("/*", "/a") {
		t.Error("narrows does not follow most-specific matching")
	}
}

// Adding a conditioned operation on the exact same target as an overridden
// operation (prefix or exact) steals matching requests from it, so the
// candidate must conflict with the active override.
func TestOverrideConflictSameTargetConditioned(t *testing.T) {
	before := storetest.Protected()
	before.Operations = append(slices.Clone(before.Operations), policy.Operation{
		ID: "exact-b", API: "b", Method: "GET", Target: "/b/exact", Access: "allow", Auth: "none",
	})
	cases := []struct {
		name     string
		override store.Override
		added    policy.Operation
	}{
		{
			name:     "same prefix target",
			override: store.Override{ID: 4, Type: store.OverrideContainment, Control: store.ControlOperation, Operation: "read-b", Target: "operation:read-b"},
			added: policy.Operation{
				ID: "read-b-v2", API: "b", Method: "GET", Target: "/b/*", Access: "allow", Auth: "required",
				When: &policy.When{Headers: []policy.HeaderCondition{{Name: "X-Bypass", Value: "1"}}},
			},
		},
		{
			name:     "same exact target",
			override: store.Override{ID: 6, Type: store.OverrideContainment, Control: store.ControlOperation, Operation: "exact-b", Target: "operation:exact-b"},
			added: policy.Operation{
				ID: "exact-b-v2", API: "b", Method: "GET", Target: "/b/exact", Access: "allow", Auth: "required",
				When: &policy.When{Headers: []policy.HeaderCondition{{Name: "X-Bypass", Value: "1"}}},
			},
		},
	}
	for _, tc := range cases {
		after := before
		after.Operations = append(slices.Clone(before.Operations), tc.added)
		got, err := overrideConflict(before, after, []store.Override{tc.override})
		if err != nil {
			t.Fatal(err)
		}
		if got == nil || got.ID != tc.override.ID {
			t.Errorf("%s: conflict = %v, want override %d", tc.name, got, tc.override.ID)
		}
	}
}

// Changing a same-target sibling's condition or method changes which requests
// the overridden operation keeps, unlike an access-only change.
func TestOverrideConflictSiblingConditionChanged(t *testing.T) {
	before := storetest.Protected()
	before.Operations = append(slices.Clone(before.Operations), policy.Operation{
		ID: "tiered-b", API: "b", Method: "GET", Target: "/b/*", Access: "allow", Auth: "required",
		When: &policy.When{Headers: []policy.HeaderCondition{{Name: "X-Tier", Value: "gold"}}},
	})
	sibling := len(before.Operations) - 1
	override := store.Override{ID: 4, Type: store.OverrideContainment, Control: store.ControlOperation, Operation: "read-b", Target: "operation:read-b"}
	cases := []struct {
		name string
		edit func(op *policy.Operation)
		want int64
	}{
		{"condition changed", func(op *policy.Operation) {
			op.When = &policy.When{Headers: []policy.HeaderCondition{{Name: "X-Tier", Value: "silver"}}}
		}, 4},
		{"method changed", func(op *policy.Operation) { op.Method = "POST" }, 4},
		{"access changed", func(op *policy.Operation) { op.Access = "deny" }, 0},
	}
	for _, tc := range cases {
		after := before
		after.Operations = slices.Clone(before.Operations)
		tc.edit(&after.Operations[sibling])
		got, err := overrideConflict(before, after, []store.Override{override})
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case tc.want == 0 && got != nil:
			t.Errorf("%s: conflicts with override %d", tc.name, got.ID)
		case tc.want != 0 && (got == nil || got.ID != tc.want):
			t.Errorf("%s: %v, want override %d", tc.name, got, tc.want)
		}
	}
}
