// The audit writer: batching, numbering, syncing, rotation and summaries.

package audit

import (
	"errors"
	"time"
)

// run is the writer. It writes the queued events in batches, in queue order,
// until the queue is closed and empty, which only the drain does; receiving
// from a closed channel yields every value still buffered first. Once per
// SummaryInterval it writes the ingress refusals counted, and it makes the
// attempts of a log that is not open or cannot write (retryDue). The queue of a
// log that is not open or has lost its folder waits for that to end, or for a
// stop. It ends with finish (closing.go).
func (a *AuditLog) run() {
	defer close(a.done)
	tick := time.NewTicker(SummaryInterval)
	defer tick.Stop()
	checkpoints := time.NewTicker(CheckpointInterval)
	defer checkpoints.Stop()
	retry := time.NewTimer(spaceRetry)
	defer retry.Stop()
	window := time.NewTimer(0)
	defer window.Stop()
	batch := make([]*auditEntry, 0, BatchSize)
	last := a.opening.last
	for {
		a.writeHeld()
		queue := a.queue
		if last != nil && a.parked() {
			queue = nil
		}
		select {
		case entry := <-a.evictCh:
			// A record its caller withdrew is never written: the file stays.
			if entry.state.CompareAndSwap(entryQueued, entryTaken) {
				entry.done <- a.writeMaintenance(entry)
			}
		case entry, open := <-queue:
			if !open {
				a.finish()
				return
			}
			batch = a.fill(a.take(batch[:0], entry))
			if a.window > 0 && len(batch) > 1 {
				batch = a.gather(batch, window)
			}
			if len(batch) > 0 {
				a.answer(batch, a.write(batch, countedBatch))
			}
			// Cleared, so finished events are not kept reachable.
			clear(batch)
		case <-a.moved:
			a.recount()
		case <-tick.C:
			if !a.parked() {
				a.writeSummary()
			}
		case <-checkpoints.C:
			if !a.parked() {
				a.writeCheckpoint()
			}
		case <-a.opening.wake:
			if a.currentHealth() == healthWriting {
				a.retryStartup()
			}
		case <-retry.C:
			retry.Reset(a.retryDue())
		case <-last:
			last = nil
			if a.unopened() {
				a.retryHealth()
			}
		}
	}
}

// retryDue makes the attempt that is due and returns the time to the next one, which
// starts when this one has returned. A replacement that a failed write began counts too.
func (a *AuditLog) retryDue() time.Duration {
	if rest := spaceRetry - time.Since(a.replaced); rest > 0 {
		return rest
	}
	a.retryHealth()
	return spaceRetry
}

// retryHealth tries once to open the log, or to write again after an outage.
func (a *AuditLog) retryHealth() {
	switch a.currentHealth() {
	case healthOpening, healthConflict:
		a.await(a.opening.attempt())
	case healthLost:
		if a.regain() {
			a.retryHealth()
		}
	case healthDown:
		a.replace()
	case healthNoSpace:
		a.retrySpace()
	case healthFull:
		if a.guard() == nil {
			a.retryStartup()
			a.leaveFull()
		}
	case healthWriting:
		a.retryStartup()
	case healthFailed:
	}
}

// take adds entry, which keeps its queue place until settle, to batch unless its
// Commit withdrew it; a withdrawn entry is no longer accepted and is never written.
func (a *AuditLog) take(batch []*auditEntry, entry *auditEntry) []*auditEntry {
	if entry.done != nil && !entry.state.CompareAndSwap(entryQueued, entryTaken) {
		a.accepted.Add(^uint64(0))
		a.places.Add(-1)
		return batch
	}
	return append(batch, entry)
}

// refusal reports whether err refused a batch that the log may take later:
// write has then counted its events that nobody waits for as lost.
func refusal(err error) bool {
	return errors.Is(err, errStorageFull) || errors.Is(err, errNoSpace) || errors.Is(err, errDown)
}

// settle frees the queue places of a written batch, then acknowledges its
// waiting entries with err: a producer that was told finds its place free. A
// batch refused for want of room (files or space) is no longer accepted, as at a
// full queue; write counted those nobody waits for as lost.
func (a *AuditLog) settle(batch []*auditEntry, err error) {
	if refusal(err) {
		a.accepted.Add(-uint64(len(batch)))
	}
	a.places.Add(-int64(len(batch)))
	a.progress.settle(batch, err == nil)
	for _, entry := range batch {
		if entry.done != nil {
			entry.done <- err
		}
	}
}

func (a *AuditLog) fill(batch []*auditEntry) []*auditEntry {
	for len(batch) < BatchSize {
		select {
		case entry, open := <-a.queue:
			if !open {
				return batch
			}
			batch = a.take(batch, entry)
		default:
			return batch
		}
	}
	return batch
}

// gather adds events arriving within the sync window to batch, up to
// auditBatchSize, so they share its sync: a burst costs one sync instead of
// one per arrival. Only a batch that already has siblings waits; a lone
// event is synced at once (PostgreSQL's commit_siblings). No event is
// acknowledged before the sync that covers it.
func (a *AuditLog) gather(batch []*auditEntry, window *time.Timer) []*auditEntry {
	a.progress.gather(true)
	defer a.progress.gather(false)
	window.Reset(a.window)
	for len(batch) < BatchSize {
		select {
		case entry, open := <-a.queue:
			if !open {
				return batch
			}
			batch = a.take(batch, entry)
		case <-window.C:
			return batch
		}
	}
	window.Stop()
	return batch
}

// writeSummary writes the ingress refusals counted since the last summary.
// When the log refuses it, its counts join the pending loss count, which a
// later write or the stop reports. Without its folder or lock it keeps them.
func (a *AuditLog) writeSummary() {
	if a.guard() != nil || a.unsent != nil && !a.sendSummary(a.unsent) {
		return
	}
	if e, ok := a.takeSummary(); ok {
		a.sendSummary(&auditEntry{event: a.stamp(e)})
	}
}

// sendSummary writes or counts summary, and reports false when the log lost its folder
// or lock and keeps it.
func (a *AuditLog) sendSummary(summary *auditEntry) bool {
	a.unsent = nil
	err := a.writeOwn(summary, summaryBatch)
	switch {
	case err == nil:
		return true
	case errors.Is(err, errIdentity):
		a.unsent = summary
		return false
	case !refusal(err):
		a.lose(summaryBatch, []*auditEntry{summary})
	}
	a.summary.settle(unacknowledged([]*auditEntry{summary}))
	return true
}

// write writes batch at the end of the log, after a pending rotation marker
// and the pending loss count, and syncs it. Records are numbered as they are
// encoded, so seq rises by one in file order. When a rotation is due and
// the active folder is full under FullRefuse, the file system has no space,
// or the active file is being replaced, the batch is refused and its
// unacknowledged events are counted as lost; any other failure replaces the
// active file (recover.go).
func (a *AuditLog) write(batch []*auditEntry, scope batchScope) error {
	switch a.currentHealth() {
	case healthOpening, healthConflict:
		return errNotOpen // no refusal: the records stay accepted and not written
	case healthLost:
		return a.missing // answer keeps the batch
	case healthFailed:
		return errAuditFailed
	case healthNoSpace:
		a.lose(scope, batch)
		return errNoSpace
	case healthDown:
		a.lose(scope, batch)
		return errDown
	case healthFull:
		if err := a.guard(); err != nil {
			return err
		}
		// The log's own records still go in the room the active file has.
		if !a.leaveFull() && (scope == countedBatch || scope == summaryBatch) {
			a.lose(scope, batch)
			return errStorageFull
		}
	case healthWriting:
	}
	if err := a.flushStartup(startupBatch); err != nil {
		if refusal(err) {
			a.lose(scope, batch)
		}
		return err
	}
	return a.writeBatch(batch, scope)
}

func (a *AuditLog) checkpointFrom(e Event) *Checkpoint {
	return &Checkpoint{
		Boot:      a.boot,
		SHA256:    e.Digest,
		Kid:       e.Target,
		Signature: e.Signature,
		Time:      e.Time,
	}
}
