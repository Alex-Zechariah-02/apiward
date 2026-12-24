// Save histograms place each bound and overflow observation in one bucket.

package audit

import (
	"slices"
	"testing"
	"time"
)

func TestSaveHistogramCoversBoundsAndOverflow(t *testing.T) {
	t.Parallel()
	var log AuditLog
	bounds := log.Saves().Bounds
	// Dashboards and alerts name these bounds.
	want := []float64{0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.1, 0.5, 1, 2, 10}
	if !slices.Equal(bounds[:], want) {
		t.Fatalf("save histogram bounds %v, want %v", bounds, want)
	}
	var total time.Duration
	var slow int64
	const slowest = 100 * time.Millisecond
	for _, upper := range bounds {
		wait := time.Duration(upper * float64(time.Second))
		log.saves.observe(wait)
		total += wait
		if wait >= slowest {
			slow++
		}
	}
	last := time.Duration(bounds[len(bounds)-1] * float64(time.Second))
	log.saves.observe(last + time.Nanosecond)
	total += last + time.Nanosecond
	slow++
	var quick AuditLog
	quick.saves.observe(slowest - time.Nanosecond)
	if n := quick.Saves().Slow; n != 0 {
		t.Errorf("a save just below %s counted as slow", slowest)
	}
	got := log.Saves()
	if got.Sum != total.Seconds() {
		t.Errorf("histogram sum is %g seconds, want %g", got.Sum, total.Seconds())
	}
	if got.Slow != slow {
		t.Errorf("histogram counted %d slow saves, want %d", got.Slow, slow)
	}
	if got.Count != uint64(len(bounds)+1) {
		t.Fatalf("histogram counted %d observations, want %d", got.Count, len(bounds)+1)
	}
	if len(got.Buckets) != len(bounds)+1 {
		t.Fatalf("histogram has %d counters for %d bounds", len(got.Buckets), len(bounds))
	}
	for bucket, count := range got.Buckets {
		if count != 1 {
			t.Errorf("bucket %d counted %d observations, want one", bucket, count)
		}
	}
}
