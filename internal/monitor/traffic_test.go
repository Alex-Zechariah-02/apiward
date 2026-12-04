// Traffic-group settlement: a settled copy owns its durations.

package monitor

import (
	"net/http"
	"slices"
	"testing"
)

func TestSettleCopiesDurations(t *testing.T) {
	t.Parallel()
	group := TrafficGroup{}
	for _, duration := range []float64{3, 1, 2} {
		group.Add(&Entry{DurationMS: duration, Decision: Allowed, Status: http.StatusOK})
	}
	settled := group.Settle()
	for i := range group.durations {
		group.durations[i] = 100 + float64(i)
	}
	if !slices.Equal(settled.durations, []float64{1, 2, 3}) {
		t.Fatalf("settled durations %v, want [1 2 3]", settled.durations)
	}
}
