// The override limits at their bounds: the largest rate count, a full set
// of active overrides, and the request past it.

package controller

import (
	"fmt"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// A rate override may name the largest count a policy rate rule accepts.
func TestOverrideCountAtBound(t *testing.T) {
	o, err := rateOverride(store.OverrideException, "read-a", compile.MaxRateCount, 60).check()
	if err != nil || o.Count != compile.MaxRateCount {
		t.Fatalf("count %d: %+v %v", compile.MaxRateCount, o, err)
	}
}

// Exactly MaxActiveOverrides overrides are not too many for a generation,
// while a proposal is refused once that many are active.
func TestOverrideSetAtBound(t *testing.T) {
	// Each added role may hold a permit on each of the base's allowed
	// operations, giving MaxActiveOverrides distinct valid exceptions.
	ops := []string{"read-a", "write-a", "read-b"}
	base := storetest.Protected()
	for i := 0; i*len(ops) < store.MaxActiveOverrides; i++ {
		base.Roles = append(base.Roles, policy.Role{ID: fmt.Sprintf("R%d", i)})
	}
	full := make([]store.Override, store.MaxActiveOverrides)
	expiry := time.UnixMilli(time.Now().Add(time.Hour).UnixMilli())
	for i := range full {
		o, err := permitOverride(store.OverrideException, fmt.Sprintf("R%d", i/len(ops)), ops[i%len(ops)], 60).check()
		if err != nil {
			t.Fatal(err)
		}
		o.ID, o.ExpiresAt = int64(i+1), expiry
		full[i] = o
	}
	if _, err := effectiveGeneration(closedNetwork(t), base, 7, time.Time{}, full, policy.Limits{}, nil); err != nil {
		t.Fatalf("%d valid overrides: %v", len(full), err)
	}
	a := store.Authority{Mode: store.ModeNormal, Confirmed: 1, Overrides: full}
	request := permitOverride(store.OverrideException, "READER", "write-a", 60)
	if _, code, _, _ := proposeOverride(a, 1, request, "admin", time.Now()); code != "OVERRIDE_LIMIT" {
		t.Fatalf("with %d active: %q, want OVERRIDE_LIMIT", len(full), code)
	}
	a.Overrides = full[:len(full)-1]
	if o, code, _, _ := proposeOverride(a, 1, request, "admin", time.Now()); code != "" || o.Role != "READER" || o.Operation != "write-a" {
		t.Fatalf("with %d active: %q and %+v, want the override", len(a.Overrides), code, o)
	}
}
