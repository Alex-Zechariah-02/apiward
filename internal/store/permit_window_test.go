// Permit-use replacement tests cover clearing the persisted tracking window.

package store_test

import (
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func TestReplacePermitUseClearsWindow(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Millisecond)
	cutoff := now.Add(-time.Hour)
	first := store.PermitUseState{
		Since: cutoff, Requests: 10,
		Used: []store.PermitUseRow{{Role: "READER", Operation: "read", LastUsed: now}},
	}
	if err := st.ReplacePermitUse(ctx, first, cutoff); err != nil {
		t.Fatal(err)
	}
	before, err := st.LoadPermitUse(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !before.Since.Equal(first.Since) || before.Requests != first.Requests || len(before.Used) != 1 {
		t.Fatalf("initial permit use = %+v, want %+v", before, first)
	}
	if err := st.ReplacePermitUse(ctx, store.PermitUseState{}, cutoff); err != nil {
		t.Fatal(err)
	}
	after, err := st.LoadPermitUse(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !after.Since.IsZero() || after.Requests != 0 || len(after.Used) != 0 {
		t.Errorf("permit use after clearing = %+v, want empty state", after)
	}
}
