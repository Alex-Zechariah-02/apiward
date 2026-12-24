// A key's use report never shows a count without a time, nor a time without a
// count, however a reader and a verification interleave.

package pipeline

import (
	"testing"
	"time"
)

func TestKeyUseTimeOnlyWithCount(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC).UnixNano()
	var between KeyUse
	between.lastNano.Store(at) // the state between record's two stores
	if count, last := between.Read(); count != 0 || last != 0 {
		t.Fatalf("between the two stores: count %d, last %d; want neither", count, last)
	}
	// Enough first verifications that a reader meets one between its two stores.
	for range 20_000 {
		var use KeyUse
		done := make(chan struct{})
		go func() {
			use.record(at)
			close(done)
		}()
		for recorded := false; !recorded; {
			select {
			case <-done:
				recorded = true
			default:
			}
			if count, last := use.Read(); (count == 0) != (last == 0) {
				t.Fatalf("count %d with last %d", count, last)
			}
		}
		if count, last := use.Read(); count != 1 || last != at {
			t.Fatalf("after a verification: count %d, last %d; want 1 and %d", count, last, at)
		}
	}
}
