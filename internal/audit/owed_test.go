// A record that is owed keeps the log from a clean end until it is saved: the outcome
// of a change that is made already, and the refusal that ends an admitted request.

package audit

import (
	"context"
	"errors"
	"testing"
)

func TestUnsavedOutcomePreventsTheCleanEnd(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		kind  string
		again bool // the outcome is saved later
		owed  uint64
	}{
		"outcome never saved":    {TransitionCommitted, false, 1},
		"outcome saved later":    {TransitionCommitted, true, 0},
		"intent before a change": {TransitionIntent, false, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, release := heldAudit(t)
			ended, end := context.WithCancel(t.Context())
			end()
			event := Event{Kind: test.kind, Transition: "change-1"}
			if err := a.Commit(ended, event); !errors.Is(err, ErrTimedOut) {
				t.Fatalf("commit on a held log: %v", err)
			}
			release()
			if test.again {
				if err := a.Commit(t.Context(), event); err != nil {
					t.Fatal(err)
				}
			}
			err := a.Close(t.Context())
			incomplete, _ := errors.AsType[*Incomplete](err)
			if test.owed == 0 && err != nil || test.owed > 0 && (incomplete == nil || incomplete.Refused[test.kind] != test.owed) {
				t.Errorf("close: %v, want %d owed", err, test.owed)
			}
			if clean := marked(t, a.path); clean != (test.owed == 0) {
				t.Errorf("audit.closed written: %t", clean)
			}
		})
	}
}
