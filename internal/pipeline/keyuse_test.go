// A key's use report never shows a time without a count: verify stores the
// time first, so a reader between the two stores sees neither.

package pipeline

import (
	"testing"
	"time"
)

func TestKeyUseTimeOnlyWithCount(t *testing.T) {
	t.Parallel()
	var use KeyUse
	at := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC).UnixNano()
	use.seen(at)
	if use.Count() != 0 || use.Last() != 0 {
		t.Fatalf("between verify's two stores: count %d, last %d; want neither", use.Count(), use.Last())
	}
	use.verified.Add(1)
	if use.Count() != 1 || use.Last() != at {
		t.Fatalf("after a verification: count %d, last %d; want 1 and %d", use.Count(), use.Last(), at)
	}
}
