// Queue entry ownership, withdrawal and durable acknowledgement.

package audit

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

// auditEntry is one queued event. The queue holds pointers, so its ring
// keeps one word per place instead of a whole event.
type auditEntry struct {
	event Event
	done  chan error // nil for events that need no acknowledgement
	owed  bool       // set when no loss count may cover the event, whatever its kind
	// state settles an acknowledged entry once: the writer takes it, or a
	// Commit whose wait ended withdraws it first, so it is never written.
	state atomic.Int32
	// saved is set once the writer has synced the event, also when nobody waits any more.
	saved atomic.Bool
	// answers is the refused write an eviction answers, counted as
	// spaceFails; 0 for an eviction over a budget or for free space.
	answers uint64
	// queued is when the entry joined the queue, and settled that the writer has
	// answered it; both guarded by progress.mu.
	queued  time.Time
	settled bool
}

const (
	entryQueued int32 = iota
	entryTaken
	entryWithdrawn
)

// ErrTimedOut is Commit's error when its wait ended before the record was
// synced. The record was withdrawn, or, if the writer had already taken it,
// is written; either way the caller records the refusal that supersedes it.
var ErrTimedOut = fmt.Errorf("%w: acknowledgement timed out", errAuditFailed)

// ErrTaken is ErrTimedOut for a record that the writer had already taken.
var ErrTaken = fmt.Errorf("%w with the record in the writer", ErrTimedOut)

// Commit records an event and waits for durable acknowledgement. A failed log,
// one that has let its last producer go, a file system without space, a stalled
// writer, or a full queue, refuses it at once. When ctx ends first it withdraws the event if the
// writer has not taken it, and returns ErrTimedOut.
func (a *AuditLog) Commit(ctx context.Context, e Event) error {
	entry := &auditEntry{event: e, done: make(chan error, 1)}
	err := a.commit(ctx, entry)
	if e.Transition == "" || e.Kind == TransitionIntent || errors.Is(err, errAuditClosed) {
		return err
	}
	// The change is made already: its outcome is owed until one is saved.
	if err != nil {
		a.refused.owe(entry)
	} else {
		a.refused.settle(e.Transition)
	}
	return err
}

// Settle ends what the log is owed for a change whose outcome a search found.
func (a *AuditLog) Settle(transition string) { a.refused.settle(transition) }

func (a *AuditLog) commit(ctx context.Context, entry *auditEntry) error {
	if err := a.enqueue(entry, time.Now().UTC()); err != nil {
		return err
	}
	start := time.Now()
	select {
	case err := <-entry.done:
		a.saves.observe(time.Since(start))
		return err
	case <-ctx.Done():
		if entry.state.CompareAndSwap(entryQueued, entryWithdrawn) {
			return ErrTimedOut
		}
		if entry.event.Transition != "" {
			a.late.add(entry)
		}
		return ErrTaken
	}
}
