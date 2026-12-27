// Durable audit queue: accepting, stamping and closing.

package audit

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// auditEntry is one queued event. The queue holds pointers, so its ring
// keeps one word per place instead of a whole event.
type auditEntry struct {
	event Event
	done  chan error // nil for events that need no acknowledgement
	// state settles an acknowledged entry once: the writer takes it, or a
	// Commit whose wait ended withdraws it first, so it is never written.
	state atomic.Int32
	// answers is the refused write an eviction answers, counted as
	// spaceFails; 0 for an eviction over a budget or for free space.
	answers uint64
}

const (
	entryQueued int32 = iota
	entryTaken
	entryWithdrawn
)

// ErrIncomplete is Close's error when accepted events or the count of
// refused events were not written.
var ErrIncomplete = errors.New("audit log incomplete")

// ErrTimedOut is Commit's error when its wait ended before the record was
// synced. The record was withdrawn, or, if the writer had already taken it,
// is written; either way the caller records the refusal that supersedes it.
var ErrTimedOut = fmt.Errorf("%w: acknowledgement timed out", errAuditFailed)

type incompleteError struct {
	accepted, refused uint64
}

func (e *incompleteError) Error() string {
	return fmt.Sprintf("audit log incomplete: %d accepted events and the count of %d refused events not written", e.accepted, e.refused)
}

func (e *incompleteError) Unwrap() error { return ErrIncomplete }

type drainTimeout struct {
	accepted, refused uint64
	archiving         bool // the archiver's pass had not ended
}

func (e *drainTimeout) Error() string {
	text := fmt.Sprintf("audit log not drained within the stop bound: %d accepted events and the count of %d refused events not confirmed written", e.accepted, e.refused)
	if e.archiving {
		text += "; the archiver was still working on a file"
	}
	return text
}

// Commit records an event and waits for durable acknowledgement. A failed or
// closing log, a file system without space, or a full queue, refuses it at
// once. When ctx ends first it withdraws the event if the writer has not
// taken it, and returns ErrTimedOut.
func (a *AuditLog) Commit(ctx context.Context, e Event) error {
	if h := a.currentHealth(); h == healthFailed || h == healthNoSpace || h == healthDown {
		return errAuditFailed
	}
	entry := &auditEntry{event: e, done: make(chan error, 1)}
	if err := a.enqueue(entry, time.Now().UTC()); err != nil {
		return fmt.Errorf("%w: %w", errAuditFailed, err)
	}
	start := time.Now()
	select {
	case err := <-entry.done:
		a.saves.observe(time.Since(start))
		return err
	case <-ctx.Done():
		if !entry.state.CompareAndSwap(entryQueued, entryWithdrawn) && e.Transition != "" {
			a.late.add(entry)
		}
		return ErrTimedOut
	}
}

// Record queues an event without waiting. An event that cannot be queued,
// because the log has failed, its queue has no room for it (see RecordRoom)
// or it is closing, is counted; the writer writes the count with its next
// batch, or as it ends.
//
// It returns the time the record is stamped with, also when it is lost,
// so a live view of the same event shows the same time.
func (a *AuditLog) Record(e Event) time.Time {
	at := time.Now().UTC()
	if a.currentHealth() == healthFailed || a.enqueue(&auditEntry{event: e}, at) != nil {
		a.lost.Add(1)
	}
	return at
}

// ackShare divides queue capacity; the last 1/ackShare is kept for acknowledged events.
const ackShare = 4

// RecordRoom is how many queued events still leave room for an event nobody
// waits for: the last quarter of a queue of capacity events is kept for
// acknowledged ones (admissions, administrator intents). Refused requests
// need no sign-in, and a flood of their records must not refuse those.
func RecordRoom(capacity int) int { return capacity - capacity/ackShare }

// enqueue stamps and queues an entry, unless the log is closing or its queue
// has no room for it: an acknowledged entry (done set) may take any free
// place, any other only within RecordRoom. A refused event is counted in
// the next loss record; the writer numbers only written records, so seq
// rises by one in file order. Queueing never waits, so the read lock is held
// only briefly.
func (a *AuditLog) enqueue(entry *auditEntry, at time.Time) error {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.closing {
		return errAuditClosed
	}
	// Counted before the writer can receive it, so written never exceeds
	// accepted.
	a.accepted.Add(1)
	entry.event = a.stampAt(entry.event, at)
	limit := cap(a.queue)
	if entry.done == nil {
		limit = RecordRoom(limit)
	}
	if !a.claim(limit) {
		a.accepted.Add(^uint64(0))
		return errQueueFull
	}
	// Cannot block: the reserved place is free until the writer takes it.
	a.queue <- entry
	return nil
}

func (a *AuditLog) claim(limit int) bool {
	for {
		taken := a.places.Load()
		if taken >= int64(limit) {
			return false
		}
		if a.places.CompareAndSwap(taken, taken+1) {
			return true
		}
	}
}

// stamp sets the schema and time of e and bounds its client-controlled
// strings; the writer numbers it (seal) as it writes it.
func (a *AuditLog) stamp(e Event) Event { return a.stampAt(e, time.Now().UTC()) }

func (a *AuditLog) stampAt(e Event, at time.Time) Event {
	e.Schema = EventSchema
	e.Time = at
	if e.ClientAddress != "" && a.privacy.Mode != "" {
		e.ClientAddress = a.privacy.address(e.ClientAddress)
	}
	// The list is the caller's: mask a copy.
	e.Addresses = slices.Clone(e.Addresses)
	for i := range e.Addresses {
		e.Addresses[i].Address = a.privacy.address(e.Addresses[i].Address)
	}
	// The method is cut silently: Truncated (path_truncated) is the path's.
	if len(e.Method) > MaxLoggedMethod {
		e.Method = e.Method[:MaxLoggedMethod]
	}
	e.Bound()
	// A substring can retain the complete request target's backing storage.
	e.Method, e.Path, e.ForwardedPath = strings.Clone(e.Method), strings.Clone(e.Path), strings.Clone(e.ForwardedPath)
	return e
}

// Bound cuts the paths of e to the length a record keeps and notes the cut.
func (e *Event) Bound() {
	if len(e.Path) > MaxLoggedPath {
		e.Path = Cut(e.Path, MaxLoggedPath)
		e.Truncated = true
	}
	if len(e.ForwardedPath) > MaxLoggedPath {
		e.ForwardedPath = Cut(e.ForwardedPath, MaxLoggedPath)
		e.Truncated = true
	}
}

// PathCut reports whether the cut that a record notes may be its path's: a
// cut text ends within one character of the bound.
func (e *Event) PathCut() bool {
	const whole = MaxLoggedPath - utf8.UTFMax
	return e.Truncated && (len(e.Path) > whole || len(e.ForwardedPath) <= whole)
}

// seal numbers e as the next record in file order; only the writer calls it.
func (a *AuditLog) seal(e *Event) {
	a.seq++
	e.Seq = a.seq
	e.ID = a.boot + "-" + strconv.FormatUint(a.seq, 10)
}

// errStartFailed marks Close of a log whose startup failed.
var errStartFailed = errors.New("audit log failed to start")

// Close ends the log. From the moment it begins no event can be queued:
// Record counts it as lost and Commit refuses it. It then waits, until ctx is
// done, for the writer to write every event queued before, then the pending
// loss count, and to close the file. It returns nil only when all of that was
// written and synced; otherwise it reports what is not confirmed written. A
// writer blocked in the file system cannot be interrupted: when ctx ends
// first, the writer keeps the file and may still finish. Each later call
// reports the state it then finds.
func (a *AuditLog) Close(ctx context.Context) error {
	// The archiver's records need the queue, so it stops first.
	halted := a.archive.halt(ctx)
	a.mu.Lock()
	if !a.closing {
		a.closing = true
		close(a.queue)
	}
	a.mu.Unlock()
	select {
	case <-a.done:
	case <-ctx.Done():
		select {
		case <-a.done:
		default:
			a.scheduleRelease()
			events, lost := a.Unconfirmed()
			return &drainTimeout{accepted: events, refused: lost, archiving: !halted}
		}
	}
	if !a.archive.closed() {
		a.scheduleRelease()
		events, lost := a.Unconfirmed()
		return &drainTimeout{accepted: events, refused: lost, archiving: true}
	}
	ownerErr := a.releaseOwner()
	if a.openErr != nil {
		return errors.Join(fmt.Errorf("%w: %w", errStartFailed, a.openErr), ownerErr)
	}
	if events, lost := a.Unconfirmed(); events > 0 || lost > 0 {
		return errors.Join(&incompleteError{accepted: events, refused: lost}, ownerErr)
	}
	return errors.Join(a.fileErr, ownerErr)
}

// Unconfirmed returns the number of accepted events not yet written and
// synced, and the count of refused events not yet in the file.
func (a *AuditLog) Unconfirmed() (events, lost uint64) {
	// written first: accepted only grows and never trails it, so the
	// difference cannot wrap below zero.
	written := a.written.Load()
	return a.accepted.Load() - written, a.lost.Load()
}

// Cut returns text's first bound bytes, fewer when the bound falls inside a
// UTF-8 sequence, so a stored copy and every view of it hold the same text.
func Cut(text string, bound int) string {
	if len(text) <= bound {
		return text
	}
	for bound > 0 && !utf8.RuneStart(text[bound]) {
		bound--
	}
	return text[:bound]
}
