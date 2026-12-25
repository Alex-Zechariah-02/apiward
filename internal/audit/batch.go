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
	// receiptBatch is the record of an archived file, or the startup records
	// owed before it, which may pass the size bound by receiptRoom while the folder has no room for another file.
	receiptBatch
)

// receiptRoom is how far receipts, and the startup records owed before them, may
// pass the size bound of a full log's file, which cannot rotate.
const receiptRoom = 64 << 10

// receiptBound is the size up to which a full log with files of maxBytes takes
// receipts. No file may outgrow what a compressed file's header may state, the
// chain record that ends each batch included.
func receiptBound(maxBytes int64) int64 {
	return min(maxBytes+receiptRoom, MaxAuditBytes-MaxRecordBytes)
}

func (scope batchScope) refused(batch []*auditEntry) uint64 {
	if scope != countedBatch {
		return 0
	}
	return unacknowledged(batch)
}

func (a *AuditLog) writeBatch(batch []*auditEntry, scope batchScope) error {
	mark := a.seq
	rotatedNow := false
	lost := a.lost.Load()
	buffer := a.encode(a.encoded[:0], lost, batch)
	// A rotation before the repair would close the file on its torn line.
	if a.repair == nil && a.size > 0 && a.size+int64(len(buffer)) > a.maxBytes {
		err := a.makeRoom()
		full := errors.Is(err, errFull)
		if full {
			a.markFull(err)
		}
		if !full || scope != receiptBatch || a.size+int64(len(buffer)) > receiptBound(a.maxBytes) {
			a.seq = mark
			if full {
				a.lost.Add(scope.refused(batch))
				return errStorageFull
			}
			if err == nil {
				err = a.rotate()
			}
			if err != nil {
				a.lost.Add(scope.refused(batch))
				return a.failWrite(err, reasonRotation)
			}
			rotatedNow = true
			a.moveHealth(healthFull, healthWriting)
			mark = a.seq
			buffer = a.encode(buffer[:0], lost, batch)
		}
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
	if err := a.extend(buffer, mark, a.releaseReserve); err != nil {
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
	return nil
}

// extend chains and syncs buffer, whose records are numbered from mark, at the
// end of the file. When the disk is full it writes once more if release frees
// space; a failure takes the numbers back.
func (a *AuditLog) extend(buffer []byte, mark uint64, release func() bool) error {
	// The terminator belongs to the previous run, outside the new chain.
	buffer, head := a.chain(buffer, a.head)
	if a.repair != nil {
		buffer = append([]byte{'\n'}, buffer...)
	}
	err := a.persist(buffer)
	if err != nil && spaceError(err) && release() {
		err = a.persist(buffer)
	}
	if err != nil {
		a.seq = mark
		return err
	}
	a.repair = nil
	a.finishBatch(buffer, head)
	return nil
}
