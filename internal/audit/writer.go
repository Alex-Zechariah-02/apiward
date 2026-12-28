// The audit writer: batching, numbering, syncing, rotation and summaries.

package audit

import (
	"errors"
	"time"
)

// run is the writer. It writes the queued events in batches, in queue order,
// until the queue is closed and empty, which only the drain does; receiving
// from a closed channel yields every value still buffered first. Once per
// SummaryInterval it writes the ingress refusals counted, and while the file
// system has no space, or the active file is being replaced, it retries
// once per spaceRetry. It ends with finish (closing.go).
func (a *AuditLog) run() {
	defer close(a.done)
	tick := time.NewTicker(SummaryInterval)
	defer tick.Stop()
	checkpoints := time.NewTicker(CheckpointInterval)
	defer checkpoints.Stop()
	retry := time.NewTicker(spaceRetry)
	defer retry.Stop()
	window := time.NewTimer(0)
	defer window.Stop()
	batch := make([]*auditEntry, 0, BatchSize)
	for {
		select {
		case entry := <-a.evictCh:
			// A record its caller withdrew is never written: the file stays.
			if entry.state.CompareAndSwap(entryQueued, entryTaken) {
				entry.done <- a.writeMaintenance(entry)
			}
		case entry, open := <-a.queue:
			if !open {
				a.finish()
				return
			}
			batch = a.fill(a.take(batch[:0], entry))
			if a.window > 0 && len(batch) > 1 {
				batch = a.gather(batch, window)
			}
			if len(batch) > 0 {
				a.settle(batch, a.write(batch, countedBatch))
			}
			// Cleared, so finished events are not kept reachable.
			clear(batch)
		case <-a.moved:
			a.recount()
		case <-tick.C:
			a.writeSummary()
		case <-checkpoints.C:
			if e, ok := a.checkpoint(a.head); ok {
				// #nosec G104 -- write records a failure in the log's health; no caller waits on a checkpoint
				a.write([]*auditEntry{{event: e}}, internalBatch)
			}
		case <-retry.C:
			a.retryHealth()
		}
	}
}

// retryHealth tries once to write again after an outage.
func (a *AuditLog) retryHealth() {
	switch a.currentHealth() {
	case healthDown:
		a.replace()
	case healthNoSpace:
		a.retrySpace()
	case healthFull:
		a.retryStartup()
		a.leaveFull()
	case healthWriting, healthFailed:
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
// later write or the stop reports.
func (a *AuditLog) writeSummary() {
	e, ok := a.takeSummary()
	if !ok {
		return
	}
	summary := []*auditEntry{{event: a.stamp(e)}}
	if err := a.write(summary, summaryBatch); err != nil {
		if !refusal(err) {
			a.lose(summaryBatch, summary)
		}
		a.summary.settle(unacknowledged(summary))
	}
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
	case healthFailed:
		return errAuditFailed
	case healthNoSpace:
		a.lose(scope, batch)
		return errNoSpace
	case healthDown:
		a.lose(scope, batch)
		return errDown
	case healthFull:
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

// publish applies a synced batch before exposing its end to Snapshot.
func (a *AuditLog) publish(p *prepared, batch []*auditEntry, scope batchScope, lost uint64) {
	a.size = p.end
	a.filled = max(a.filled, p.end)
	if scope != receiptBatch {
		a.floor = p.end
	}
	a.repair = nil
	a.marker = ""
	a.fresh = false
	a.seq = p.seq
	a.head = p.head
	if p.checkpoint != nil {
		a.lastCheckpoint.Store(p.checkpoint)
	}
	a.chainBatches.Add(1)
	a.lost.Add(-lost)
	a.lossTotal.Add(lost)
	switch scope {
	case countedBatch:
		a.written.Add(uint64(len(batch)))
		for _, entry := range batch {
			if entry.done != nil {
				entry.saved.Store(true)
			}
		}
	case summaryBatch:
		a.summary.settle(unacknowledged(batch))
	case startupBatch, owedBatch:
		clear(batch)
		a.startup = a.startup[len(batch):]
	case recoveryBatch:
		if a.downReason != "" {
			a.downSince, a.downReason, a.suspect, a.suspectEnd, a.later = time.Time{}, "", "", 0, nil
			a.recoveries.Add(1)
		}
	case internalBatch, receiptBatch:
	}
	// A rare huge batch is not kept: memory stays bounded by ordinary batches.
	if cap(p.data) <= keptBatchBytes {
		a.encoded = p.data
	}
	a.publishUsage()
}

// publishUsage copies the writer's sizes and file count for other readers.
func (a *AuditLog) publishUsage() {
	u := usageState{active: a.size, used: a.size + a.rotatedBytes, files: int64(a.rotated) + 1}
	if a.downReason != "" {
		u.doubts = append([]Doubt{{a.suspect, a.downReason, a.suspectEnd}}, a.later...)
	}
	a.usage.Store(&u)
}

// lose counts the records of a refused batch that nobody waits for: all of them
// in the pending loss count, and by kind those that a clean stop must not miss.
func (a *AuditLog) lose(scope batchScope, batch []*auditEntry) {
	if scope != countedBatch && scope != summaryBatch {
		return
	}
	a.lost.Add(unacknowledged(batch))
	for _, entry := range batch {
		if entry.done == nil && entry.mandatory() {
			a.refused.add(entry.event.Kind, 1)
		}
	}
}

// unacknowledged counts the requests behind the events of batch nobody waits
// for: one each, or every refusal an ingress summary counts.
func unacknowledged(batch []*auditEntry) uint64 {
	var n uint64
	for _, entry := range batch {
		if entry.done != nil {
			continue
		}
		if entry.event.Kind != summaryKind {
			n++
			continue
		}
		for _, count := range entry.event.Counts {
			n += count
		}
	}
	return n
}
