// The clock of the queue: a writer that a disk blocks is seen from outside, and
// neither an idle log nor another record's progress moves the clock.

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// patience is the limit of the logs in these tests.
const patience = 200 * time.Millisecond

// gatedAudit is a held log whose every batch waits, in the rotation before it, for
// one send on gate until open closes that. The writer holds turn meanwhile.
type gatedAudit struct {
	*AuditLog
	release, open func()
	gate          chan struct{}
}

func newGated(t *testing.T) gatedAudit {
	t.Helper()
	a, release := heldAudit(t)
	recoverySeed(t, a)
	gate := make(chan struct{})
	a.maxBytes, a.maxFiles, a.timeout = 1, 100, patience
	a.opener = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		<-gate
		return os.OpenFile(name, flag, perm)
	}
	open := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(open)
	return gatedAudit{AuditLog: a, release: release, open: open, gate: gate}
}

// idleAudit is a log without a file and without a writer.
func idleAudit(t *testing.T) *AuditLog {
	t.Helper()
	return newLog(filepath.Join(t.TempDir(), "audit.log"), Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Timeout: patience})
}

func wantStalled(t *testing.T, a *AuditLog, want bool, when string) {
	t.Helper()
	if got := a.Failed(); got != want {
		t.Errorf("%s: failed is %t, want %t", when, got, want)
	}
}

// wantLimit fails unless a stalls exactly when left has passed.
func wantLimit(t *testing.T, a *AuditLog, left time.Duration) {
	t.Helper()
	synctest.Sleep(left - 1)
	wantStalled(t, a, false, "before the limit")
	synctest.Sleep(1)
	wantStalled(t, a, true, "at the limit")
}

// admit commits an admission as a request does, with the limit as its wait.
func admit(t *testing.T, a *AuditLog) error {
	ctx, cancel := context.WithTimeout(t.Context(), patience)
	defer cancel()
	return a.Commit(ctx, Event{Kind: RequestAdmitted})
}

// wantRefusal fails unless a, stalled, refuses an admission at once and still
// queues a record that nobody waits for.
func wantRefusal(t *testing.T, a *AuditLog) {
	t.Helper()
	started := time.Now()
	err := admit(t, a)
	if waited := time.Since(started); waited != 0 || !errors.Is(err, errAuditFailed) || errors.Is(err, ErrTimedOut) {
		t.Errorf("an admission of a stalled log ended after %v with %v, want a refusal at once", waited, err)
	}
	queued := len(a.queue)
	a.Record(Event{Kind: RequestRejected})
	if len(a.queue) != queued+1 || a.Lost() != 0 {
		t.Errorf("a stalled log has %d records queued and %d lost, want %d and 0", len(a.queue), a.Lost(), queued+1)
	}
}

func TestBlockedRotationStalls(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g := newGated(t)
		g.release()
		first := make(chan error, 1)
		go func() { first <- admit(t, g.AuditLog) }()
		wantLimit(t, g.AuditLog, patience)
		if err := <-first; !errors.Is(err, ErrTaken) {
			t.Errorf("the blocked admission ended with %v, want %v", err, ErrTaken)
		}
		wantRefusal(t, g.AuditLog)
		g.open()
		synctest.Wait()
		wantStalled(t, g.AuditLog, false, "after the rotation")
		if err := admit(t, g.AuditLog); err != nil {
			t.Errorf("an admission after the rotation: %v", err)
		}
	})
}

func TestIdleLogStaysHealthy(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g := newGated(t)
		g.release()
		wantStalled(t, g.AuditLog, false, "before the first record")
		g.Record(Event{Kind: RequestRejected})
		g.gate <- struct{}{}
		synctest.Wait()
		synctest.Sleep(10 * patience)
		wantStalled(t, g.AuditLog, false, "after an idle time")
		g.Record(Event{Kind: RequestRejected})
		wantLimit(t, g.AuditLog, patience)
	})
}

func TestRefusedBatchDoesNotAdvance(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err  error
		left time.Duration // what the younger record's clock has left after the answer
	}{
		"refused": {err: errDown, left: 3 * patience / 4},
		"saved":   {left: patience},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := idleAudit(t)
				a.Record(Event{Kind: RequestRejected})
				synctest.Sleep(patience / 4)
				a.Record(Event{Kind: RequestRejected})
				synctest.Sleep(patience / 4)
				a.settle(a.take(nil, <-a.queue), tc.err)
				wantLimit(t, a, tc.left)
			})
		})
	}
}

// The log's own records do not wait for the queue, so one can pass an older record.
func TestPassingRecordDoesNotAdvance(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, _ := heldAudit(t)
		a.timeout = patience
		a.Record(Event{Kind: RequestRejected})
		synctest.Sleep(patience / 2)
		if err := a.writeOwn(&auditEntry{event: Event{Kind: summaryKind}}, internalBatch); err != nil {
			t.Fatal(err)
		}
		wantLimit(t, a, patience/2)
	})
}

func TestReceiptDoesNotAdvance(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g := newGated(t)
		g.release()
		receipt := make(chan error, 1)
		go func() { receipt <- g.commitReceipt(t.Context(), Event{Kind: KindArchived}) }()
		synctest.Sleep(2 * patience)
		wantStalled(t, g.AuditLog, false, "beside a blocked receipt alone")
		g.Record(Event{Kind: RequestRejected})
		synctest.Sleep(patience / 2)
		g.gate <- struct{}{}
		if err := <-receipt; err != nil {
			t.Fatal(err)
		}
		wantLimit(t, g.AuditLog, patience/2)
	})
}

// The Commit has withdrawn its record and has not returned yet.
func TestWithdrawnHeadStopsCounting(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := idleAudit(t)
		head := &auditEntry{event: Event{Kind: RequestAdmitted}, done: make(chan error, 1)}
		if err := a.enqueue(head, time.Now()); err != nil {
			t.Fatal(err)
		}
		synctest.Sleep(patience / 2)
		a.Record(Event{Kind: RequestRejected})
		if !head.state.CompareAndSwap(entryQueued, entryWithdrawn) {
			t.Fatal("the record was not withdrawn")
		}
		wantLimit(t, a, patience)
	})
}

func TestGatheringIsNotStalled(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g := newGated(t)
		g.window = 2 * patience
		g.Record(Event{Kind: RequestRejected})
		g.Record(Event{Kind: RequestRejected})
		g.release()
		wantLimit(t, g.AuditLog, g.window)
	})
}

func TestBlockedOwnRecordStalls(t *testing.T) {
	t.Parallel()
	for name, prepare := range map[string]func(*AuditLog){
		"summary": func(a *AuditLog) { a.Summarise("overload", "192.0.2.1") },
		"checkpoint": func(a *AuditLog) {
			a.signer = func([]byte) (string, []byte, error) { return "key", []byte("signature"), nil }
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				g := newGated(t)
				prepare(g.AuditLog)
				g.release()
				wantLimit(t, g.AuditLog, time.Minute+patience)
				g.open()
				synctest.Sleep(patience)
				wantStalled(t, g.AuditLog, false, "after the write")
			})
		})
	}
}

// Operator commands open the log without a limit.
func TestLogWithoutLimitNeverStalls(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := idleAudit(t)
		a.timeout = 0
		a.Record(Event{Kind: RequestRejected})
		synctest.Sleep(time.Hour)
		wantStalled(t, a, false, "without a limit")
	})
}
