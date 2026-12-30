// Unwaited submissions share a bounded queue with waited entries.

package audit

import (
	"errors"
	"time"
)

// Record queues an event without waiting. An event that cannot be queued,
// because the log has failed or its queue has no room for it (see RecordRoom),
// is counted; the writer writes the count with its next batch, or as it ends.
//
// It returns the time the record is stamped with, also when it is lost,
// so a live view of the same event shows the same time.
func (a *AuditLog) Record(e Event) time.Time { return a.record(&auditEntry{event: e}) }

// RecordOutcome is Record for the event that ends an admitted request. Losing it
// leaves an admission without its outcome, so the loss count does not cover it.
func (a *AuditLog) RecordOutcome(e Event) time.Time {
	return a.record(&auditEntry{event: e, owed: true})
}

func (a *AuditLog) record(entry *auditEntry) time.Time {
	at := time.Now().UTC()
	if err := a.enqueue(entry, at); err != nil && !errors.Is(err, errAuditClosed) {
		a.lost.Add(1)
		if entry.mandatory() {
			a.refused.add(entry.event.Kind, 1)
		}
	}
	return at
}

// ackShare divides queue capacity; the last 1/ackShare is kept for acknowledged events.
const ackShare = 4

// RecordRoom is how many events, queued or in the writer's batch, still leave
// room for an event nobody waits for: the last quarter of a queue of capacity events is kept for
// acknowledged ones (admissions, administrator intents). Refused requests
// need no sign-in, and a flood of their records must not refuse those.
func RecordRoom(capacity int) int { return capacity - capacity/ackShare }

// enqueue stamps and queues an entry, unless the log's health refuses it or its
// queue has no room for it: an acknowledged entry (done set) may take any free
// place, any other only within RecordRoom. An entry that comes after the last
// producer returned has no right to be written: whatever its kind, it is
// refused and the stop reports it. The writer numbers only written records, so
// seq rises by one in file order. Queueing never waits.
func (a *AuditLog) enqueue(entry *auditEntry, at time.Time) error {
	if !a.producers.submit() {
		a.refused.add(entry.event.Kind, 1)
		return errAuditClosed
	}
	defer a.producers.release()
	switch h := a.currentHealth(); {
	case h == healthFailed, entry.done != nil && (h == healthNoSpace || h == healthDown):
		return errAuditFailed
	case entry.done != nil && h == healthWriting && a.progress.stalled(a.timeout):
		return errAuditFailed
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
	a.progress.submit(a.queue, entry)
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
