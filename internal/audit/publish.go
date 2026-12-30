// What follows a batch: one that is saved is applied to the log's state in one step
// before readers see its end, and one that is refused leaves its count.

package audit

import "time"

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
	a.owe()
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
