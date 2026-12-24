// Traffic-group settlement: a settled copy owns its durations.

package monitor

import (
	"net/http"
	"testing"
)

func TestSettleCopiesDurations(t *testing.T) {
	t.Parallel()
	group := TrafficGroup{}
	for _, duration := range []float64{3, 1, 2} {
		group.Add(&Entry{DurationMS: duration, Decision: Allowed, Status: http.StatusOK})
	}
	settled := group.Settle()
	group.Add(&Entry{DurationMS: 0, Decision: Allowed, Status: http.StatusOK})
	group.Settle()
	if again := settled.Settle(); again.P50 != 2 || again.P95 != 3 {
		t.Fatalf("settled percentiles %v and %v after a later request, want 2 and 3", again.P50, again.P95)
	}
}
