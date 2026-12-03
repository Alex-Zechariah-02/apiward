// Override conflicts judge an operation's condition in canonical form.

package controller

import (
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// Reordering a same-target sibling's header conditions keeps the requests it
// takes, so an access change beside that difference does not conflict; a
// different header value does.
func TestOverrideConflictCanonicalCondition(t *testing.T) {
	before := storetest.Protected()
	before.Operations = append(slices.Clone(before.Operations), policy.Operation{
		ID: "tiered-b", API: "b", Method: "GET", Target: "/b/*", Access: "allow", Auth: "required",
		When: &policy.When{Headers: []policy.HeaderCondition{
			{Name: "X-Tier", Value: "gold"},
			{Name: "X-Mode", Value: "strict"},
		}},
	})
	sibling := len(before.Operations) - 1
	override := store.Override{ID: 4, Type: store.OverrideContainment, Control: store.ControlOperation, Operation: "read-b", Target: "operation:read-b"}
	cases := []struct {
		name string
		when *policy.When
		want int64
	}{
		{"same condition in another order", &policy.When{Headers: []policy.HeaderCondition{
			{Name: "X-Mode", Value: "strict"},
			{Name: "X-Tier", Value: "gold"},
		}}, 0},
		{"condition value changed", &policy.When{Headers: []policy.HeaderCondition{
			{Name: "X-Mode", Value: "strict"},
			{Name: "X-Tier", Value: "silver"},
		}}, 4},
	}
	for _, tc := range cases {
		after := before
		after.Operations = make([]policy.Operation, len(before.Operations))
		copy(after.Operations, before.Operations)
		after.Operations[sibling].When = tc.when
		after.Operations[sibling].Access = "deny"
		got := overrideConflict(before, after, []store.Override{override})
		if got == nil {
			if tc.want != 0 {
				t.Errorf("%s: no conflict, want override %d", tc.name, tc.want)
			}
			continue
		}
		if got.ID != tc.want {
			t.Errorf("%s: conflicts with override %d, want %d", tc.name, got.ID, tc.want)
		}
	}
}
