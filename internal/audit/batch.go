// Batch persistence rotates, writes and syncs records, retaining replayable work.

package audit

import "errors"

// reasonRotation fills the Reason field of recovery records for rotation failures.
const reasonRotation = "rotation_failed"

// reasonSync fills the Reason field of recovery records for write or sync failures.
const reasonSync = "sync_failed"

type batchScope uint8

const (
	countedBatch batchScope = iota
	internalBatch
)

func (scope batchScope) refused(batch []*auditEntry) uint64 {
	if scope == internalBatch {
		return 0
	}
	return unacknowledged(batch)
}

func (a *AuditLog) writeBatch(batch []*auditEntry, scope batchScope) error {
	mark := a.seq
	rotatedNow := false
	lost := a.lost.Load()
	buffer := a.encode(a.encoded[:0], lost, batch)
	if !a.needsNewline && a.size > 0 && a.size+int64(len(buffer)) > a.maxBytes {
		a.seq = mark
		if err := a.makeRoom(); errors.Is(err, errFull) {
			a.lost.Add(scope.refused(batch))
			a.markFull(err)
			return errStorageFull
		} else if err != nil {
			a.lost.Add(scope.refused(batch))
			return a.failWrite(err, reasonRotation)
		}
		if err := a.rotate(); err != nil {
			a.lost.Add(scope.refused(batch))
			return a.failWrite(err, reasonRotation)
		}
		rotatedNow = true
		a.moveHealth(healthFull, healthWriting)
		mark = a.seq
		buffer = a.encode(buffer[:0], lost, batch)
	}
	var cp *Checkpoint
	for _, entry := range batch {
		if entry.event.Kind == KindCheckpoint {
			cp = a.checkpointFrom(entry.event)
		}
	}
	if rotatedNow && a.marker != "" && cp == nil {
		if e, ok := a.checkpoint(a.head); ok {
			buffer = a.appendEvent(buffer, e)
			cp = a.checkpointFrom(e)
		}
	}
	// The terminator belongs to the previous run, outside the new chain.
	buffer, head := a.chain(buffer, a.head)
	if a.needsNewline {
		buffer = append([]byte{'\n'}, buffer...)
	}
	err := a.persist(buffer)
	if err != nil && spaceError(err) && a.releaseReserve() {
		err = a.persist(buffer)
	}
	if err != nil {
		a.seq = mark
		a.lost.Add(scope.refused(batch))
		if spaceError(err) {
			return a.enterNoSpace(err)
		}
		return a.failWrite(err, reasonSync)
	}
	a.lost.Add(-lost)
	a.lossTotal.Add(lost)
	if cp != nil {
		a.lastCheckpoint.Store(cp)
	}
	a.needsNewline = false
	a.finishBatch(buffer, head)
	return nil
}
