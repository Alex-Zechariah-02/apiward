// A record that is owed keeps the log from a clean end until it is saved: the outcome
// of a change that is made already, and the refusal that ends an admitted request.

package audit

import (
	"context"
	"errors"
	"testing"
	"time"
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

// A failed attempt and a later one with the same ID owe a record each.
func TestLaterSuccessKeepsAnUnsavedFailureOwed(t *testing.T) {
	t.Parallel()
	a, release := heldAudit(t)
	ended, end := context.WithCancel(t.Context())
	end()
	if err := a.Commit(ended, Event{Kind: TransitionFailed, Transition: "change-1"}); !errors.Is(err, ErrTimedOut) {
		t.Fatalf("commit on a held log: %v", err)
	}
	release()
	if err := a.Commit(t.Context(), Event{Kind: TransitionCommitted, Transition: "change-1"}); err != nil {
		t.Fatal(err)
	}
	var incomplete *Incomplete
	if err := a.Close(t.Context()); !errors.As(err, &incomplete) || incomplete.Refused[TransitionFailed] != 1 {
		t.Errorf("close: %v, want the failed attempt owed", err)
	}
}

// The controller tries to save an outcome again and again while the log takes none.
// The change still owes one record, whichever try is saved in the end.
func TestRepeatedTriesOweOneOutcome(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		taken bool // the writer has the first try when its wait ends, and saves it later
		owed  uint64
	}{
		"no try saved":           {false, 1},
		"the first try is saved": {true, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, release := heldAudit(t)
			ended, end := context.WithCancel(t.Context())
			end()
			event := Event{Kind: TransitionCommitted, Transition: "change-1"}
			var held []*auditEntry
			if test.taken {
				wait, stop := context.WithCancel(t.Context())
				first := make(chan error, 1)
				go func() { first <- a.Commit(wait, event) }()
				held = a.take(nil, <-a.queue)
				stop()
				if err := <-first; !errors.Is(err, ErrTaken) {
					t.Fatalf("commit with its record in the writer: %v", err)
				}
			}
			for range 3 {
				if err := a.Commit(ended, event); !errors.Is(err, ErrTimedOut) {
					t.Fatalf("commit on a held log: %v", err)
				}
			}
			// The one in the writer and the last one: tries that nothing writes do not pile up.
			if n := len(a.refused.outcomes[event.Transition]); n > len(held)+1 {
				t.Errorf("%d tries kept", n)
			}
			if len(held) > 0 {
				a.settle(held, a.write(held, countedBatch))
			}
			release()
			err := a.Close(t.Context())
			incomplete, _ := errors.AsType[*Incomplete](err)
			if test.owed == 0 && err != nil || test.owed > 0 && (incomplete == nil || incomplete.Refused[TransitionCommitted] != test.owed) {
				t.Errorf("close: %v, want %d owed", err, test.owed)
			}
		})
	}
}

// The closing write begins only while nothing is refused, however late that comes.
func TestRefusedRecordStopsTheClosingWrite(t *testing.T) {
	t.Parallel()
	a, _ := heldAudit(t)
	a.startBy = time.Now().Add(time.Minute)
	a.refused.add(RequestForwarded, 1)
	if err := a.persist([]byte("closing\n")); !errors.Is(err, errRefused) || a.size != 0 {
		t.Errorf("the closing write after a refused record: %v, %d bytes", err, a.size)
	}
	a.startBy = time.Time{}
	a.refused.kinds = nil
}
