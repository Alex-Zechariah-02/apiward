// The stored permission use survives a start whose reads failed.

package controller

import (
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// A run whose reads failed at Open adds its own use to the stored rows at the
// stop; it does not replace them.
func TestFailedLoadKeepsPermitUse(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
	day := time.Now().Add(-24 * time.Hour).Truncate(time.Millisecond)
	stored := store.PermitUseState{Since: day, Requests: 700, Used: []store.PermitUseRow{
		{Role: "READER", Operation: "read-a", LastUsed: day}, {Role: "WRITER", Operation: "write-a", LastUsed: day}}}
	st, err := store.OpenStore(t.Context(), e.database)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(st.ReplacePermitUse(t.Context(), stored, time.Time{}), st.Close()); err != nil {
		t.Fatal(err)
	}

	c, err := Prepare(e.controllerConfig(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	c.deadline.end() // every read of Open under the lock fails
	if err := c.Open(); err != nil {
		t.Fatal(err)
	}
	if c.useLoaded.Load() {
		t.Fatal("the reads of Open did not fail")
	}
	now := day.Add(time.Hour)
	c.observations.Record(audit.Event{Kind: audit.RequestForwarded, Roles: []string{"READER"}, Operation: "read-a", Time: now})
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}

	st, err = store.OpenStore(t.Context(), e.database)
	if err != nil {
		t.Fatal(err)
	}
	kept, err := st.LoadPermitUse(t.Context())
	if err := errors.Join(err, st.Close()); err != nil {
		t.Fatal(err)
	}
	last := make(map[string]time.Time, len(kept.Used))
	for _, r := range kept.Used {
		last[r.Operation] = r.LastUsed
	}
	if !kept.Since.Equal(day) || kept.Requests != 701 || len(last) != 2 || !last["read-a"].Equal(now) || !last["write-a"].Equal(day) {
		t.Fatalf("after the stop: %+v, want the stored use with one more request", kept)
	}
}
