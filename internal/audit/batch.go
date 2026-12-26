// Batch persistence rotates, writes and syncs records, retaining replayable work.

package audit

import (
	"crypto/sha256"
	"errors"
)

// reasonRotation fills the Reason field of recovery records for rotation failures.
const reasonRotation = "rotation_failed"

// reasonSync fills the Reason field of recovery records for write or sync failures.
const reasonSync = "sync_failed"

type batchScope uint8

const (
	countedBatch batchScope = iota
	internalBatch
	// receiptBatch is the record of an archived file, which may pass the size
	// bound by receiptRoom while the folder has no room for another file.
	receiptBatch
	// owedBatch is startup records that a receipt must follow. They may all
	// pass the size bound: one for each request that the last stop interrupted.
	owedBatch
)

// receiptRoom is how far receipts may pass the size bound of a full log's file,
// which cannot rotate, or its other records where those end past the bound.
const receiptRoom = 64 << 10

// receiptBound is the size up to which a full log with files of maxBytes takes
// receipts. No file may outgrow what a compressed file's header may state, the
// chain record that ends each batch included.
func receiptBound(maxBytes int64) int64 {
	return min(maxBytes+receiptRoom, MaxAuditBytes-MaxRecordBytes)
}

// takes reports whether a full log's file takes size more bytes of scope.
func (a *AuditLog) takes(scope batchScope, size int64) bool {
	switch scope {
	case receiptBatch:
		return a.size+size <= receiptBound(max(a.maxBytes, a.floor))
	case owedBatch:
		return a.size+size <= receiptBound(MaxAuditBytes)
	case countedBatch, internalBatch:
	}
	return false
}

func (scope batchScope) refused(batch []*auditEntry) uint64 {
	if scope != countedBatch {
		return 0
	}
	return unacknowledged(batch)
}

func (a *AuditLog) writeBatch(batch []*auditEntry, scope batchScope) error {
	mark := a.seq
	lost := a.lost.Load()
	buffer := a.encode(a.encoded[:0], lost, batch)
	// A rotation before the repair would close the file on its torn line.
	if a.repair == nil && a.size > 0 && a.size+int64(len(buffer)) > a.maxBytes {
		err := a.makeRoom()
		full := errors.Is(err, errFull)
		if full {
			a.markFull(err)
		}
		if !full || !a.takes(scope, int64(len(buffer))) {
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
	if cp == nil {
		buffer, cp = a.anchor(buffer)
	}
	if err := a.extend(buffer, mark, a.releaseReserve); err != nil {
		a.lost.Add(scope.refused(batch))
		if spaceError(err) {
			return a.enterNoSpace(err)
		}
		return a.failWrite(err, reasonSync)
	}
	if scope != receiptBatch {
		a.floor = a.size
	}
	a.lost.Add(-lost)
	a.lossTotal.Add(lost)
	if cp != nil {
		a.lastCheckpoint.Store(cp)
	}
	return nil
}

// anchor adds a checkpoint to the first batch of a file that a run goes on in, also
// when the batch of the rotation itself was refused: without it the run cannot be
// verified once its earlier files are gone.
func (a *AuditLog) anchor(buffer []byte) ([]byte, *Checkpoint) {
	if !a.fresh || a.marker == "" || a.head == [sha256.Size]byte{} {
		return buffer, nil
	}
	e, ok := a.checkpoint(a.head)
	if !ok {
		return buffer, nil
	}
	return a.appendEvent(buffer, e), a.checkpointFrom(e)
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
