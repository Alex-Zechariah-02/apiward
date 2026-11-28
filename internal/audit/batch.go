// Batch persistence rotates, writes and syncs records, retaining replayable work.

package audit

import "errors"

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
	lost := a.lost.Swap(0)
	buffer := a.encode(a.encoded[:0], lost, batch)
	if a.size > 0 && a.size+int64(len(buffer)) > a.maxBytes {
		a.seq = mark
		if err := a.makeRoom(); errors.Is(err, errFull) {
			a.lost.Add(lost + scope.refused(batch))
			a.markFull(err)
			return errStorageFull
		} else if err != nil {
			a.lost.Add(lost + scope.refused(batch))
			return a.failWrite(err, "rotation_failed")
		}
		rotated, err := a.rotate()
		if err != nil {
			a.lost.Add(lost + scope.refused(batch))
			return a.failWrite(err, "rotation_failed")
		}
		a.marker = rotated
		rotatedNow = true
		a.moveHealth(healthFull, healthWriting)
		mark = a.seq
		buffer = a.encode(buffer[:0], lost, batch)
	}
	var cp *Checkpoint
	for _, entry := range batch {
		if entry.event.Kind == "audit.checkpoint" {
			cp = a.checkpointFrom(entry.event)
		}
	}
	if rotatedNow && a.marker != "" && cp == nil {
		if e, ok := a.checkpoint(a.head); ok {
			buffer = a.appendEvent(buffer, e)
			cp = a.checkpointFrom(e)
		}
	}
	buffer, head := a.chain(buffer, a.head)
	err := a.persist(buffer)
	if err != nil && spaceError(err) && a.releaseReserve() {
		err = a.persist(buffer)
	}
	if err != nil {
		a.seq = mark
		a.lost.Add(lost + scope.refused(batch))
		if spaceError(err) {
			a.enterNoSpace(err)
			return errNoSpace
		}
		return a.failWrite(err, "sync_failed")
	}
	a.marker = ""
	a.fresh = false
	a.lossTotal.Add(lost)
	if cp != nil {
		a.lastCheckpoint.Store(cp)
	}
	a.finishBatch(buffer, head)
	return nil
}
