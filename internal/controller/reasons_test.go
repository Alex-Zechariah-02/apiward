// Rejection reasons without a stored disposition and the admission value list.

package controller

import (
	"log/slog"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func TestStoredAnswersNoDispositionForUnstoredReasons(t *testing.T) {
	t.Parallel()
	reasons := UnstoredReasons()
	want := []string{reasonStoreError, reasonUnavailable, reasonAuditUnavailable}
	if !slices.Equal(reasons, want) {
		t.Fatalf("unstored reasons %v, want %v", reasons, want)
	}
	for _, reason := range reasons {
		if outcome := stored(Outcome{Outcome: store.OutcomeRejected, Reason: reason}); outcome != "" {
			t.Errorf("stored outcome for %s: %q, want empty", reason, outcome)
		}
	}
	if outcome := stored(Outcome{Outcome: store.OutcomeRejected, Reason: reasonStale}); outcome != store.OutcomeRejected {
		t.Errorf("stored outcome for %s: %q, want %q", reasonStale, outcome, store.OutcomeRejected)
	}

	e := newEnv(t)
	c, err := Prepare(e.controllerConfig(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if admission := c.Admission(); !slices.Contains(Admissions(), admission) {
		t.Errorf("admission before Open %q is not in Admissions()", admission)
	}
}
