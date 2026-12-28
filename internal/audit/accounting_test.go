// What the log counts for a batch it refused: each request once, whatever
// state the log refused it in.

package audit

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRefusedBatchCountsOnce(t *testing.T) {
	t.Parallel()
	for name, state := range map[string]struct {
		health logHealth
		err    error
	}{"no space": {healthNoSpace, errNoSpace}, "down": {healthDown, errDown}, "full": {healthFull, errStorageFull}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := recoveryLog(t)
			recoverySeed(t, a)
			a.maxBytes, a.maxFiles = 1, 1
			a.health.Store(int32(state.health))
			for range 3 {
				a.Summarise("overload", "192.0.2.1")
			}
			a.writeSummary()
			if lost := a.Lost(); lost != 3 {
				t.Errorf("a refused summary of 3 requests counted %d lost", lost)
			}
			a.accepted.Store(2)
			a.settle([]*auditEntry{{}, {}}, state.err)
			if events, _ := a.Unconfirmed(); events != 0 {
				t.Errorf("%d events of a refused batch still count as accepted", events)
			}
		})
	}
}

// A batch that fails the log counts once too: its events stay accepted and
// unconfirmed, and a summary, which no queue accepted, joins the loss count.
func TestFailedBatchCountsOnce(t *testing.T) {
	t.Parallel()
	// Not even its substitute fits a line.
	wide := Event{Kind: RequestForwarded, RequestID: strings.Repeat("x", MaxRecordBytes)}
	a := recoveryLog(t)
	a.queue = make(chan *auditEntry, ackShare)
	a.Record(wide)
	batch := a.fill(nil)
	a.settle(batch, a.write(batch, countedBatch))
	if events, lost := a.Unconfirmed(); a.currentHealth() != healthFailed || events != 1 || lost != 0 || len(a.refused.copy()) != 0 {
		t.Errorf("a record that failed the log counts as %d accepted, %d lost and %v refused, want one accepted", events, lost, a.refused.copy())
	}

	b := recoveryLog(t)
	b.startup = []*auditEntry{{event: b.stamp(wide)}}
	for range 3 {
		b.Summarise("overload", "192.0.2.1")
	}
	b.writeSummary()
	if lost := b.Lost(); b.currentHealth() != healthFailed || lost != 3 {
		t.Errorf("a summary of 3 requests behind a failed startup record counted %d lost", lost)
	}
}

// Only a summary's counts are requests.
func TestLossCountsSummariesByRequest(t *testing.T) {
	t.Parallel()
	for kind, want := range map[string]uint64{"audit.ingress_summary": 5, "audit.reconciled": 1} {
		entry := &auditEntry{event: Event{Kind: kind, Counts: map[string]uint64{"a": 2, "b": 3}}}
		if got := unacknowledged([]*auditEntry{entry}); got != want {
			t.Errorf("%s with counts of 5 stands for %d requests, want %d", kind, got, want)
		}
	}
}

// A refused eviction record gives its number back, so the next record leaves
// no gap.
func TestRefusedEvictionKeepsTheSequence(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	recoverySeed(t, a)
	if err := a.enterNoSpace(diskFullError()); !errors.Is(err, errNoSpace) {
		t.Fatal(err)
	}
	a.replaced = time.Now().Add(time.Minute) // no replacement hides the refusal
	readOnly, err := os.Open(a.path)
	if err != nil {
		t.Fatal(err)
	}
	writable, before := a.file, a.seq
	a.file = readOnly
	refused := a.writeEviction(recoveryEntry(a, KindEvicted, "older.log"))
	a.file = writable
	if err := readOnly.Close(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(refused, errDown) || a.seq != before {
		t.Errorf("eviction on a read-only file: %v, sequence %d; want %v and %d", refused, a.seq, errDown, before)
	}
}
