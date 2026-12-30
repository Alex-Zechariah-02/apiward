// Batch persistence rotates, writes and syncs records, retaining replayable work.

package audit

import (
	"errors"
	"fmt"
	"time"
)

// reasonRotation fills the Reason field of recovery records for rotation failures.
const reasonRotation = "rotation_failed"

// reasonSync fills the Reason field of recovery records for write or sync failures.
const reasonSync = "sync_failed"

type batchScope uint8

const (
	countedBatch batchScope = iota
	summaryBatch
	internalBatch
	// startupBatch is records that the start owes, and recoveryBatch the last one
	// that names files in doubt, or the record that space returned; publish settles
	// what they saved.
	startupBatch
	recoveryBatch
	// receiptBatch is the record of an archived file, which may pass the size
	// bound by receiptRoom while the folder has no room for another file.
	receiptBatch
	// owedBatch is a startupBatch that a receipt must follow. Its records may all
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
	case owedBatch, recoveryBatch:
		return a.size+size <= receiptBound(MaxAuditBytes)
	case countedBatch, summaryBatch, internalBatch, startupBatch:
	}
	return false
}

func (a *AuditLog) writeBatch(batch []*auditEntry, scope batchScope) error {
	lost := a.lost.Load()
	// Owed records, and those that name replaced files, come before the count.
	if _, boundary := bounds(batch); boundary || scope == startupBatch {
		lost = 0
	}
	p := a.prepare(a.encoded[:0], lost, batch)
	// A rotation before the repair would close the file on its torn line.
	if p.err == nil && a.repair == nil && a.size > 0 && p.end > a.maxBytes {
		err := a.makeRoom()
		if err != nil {
			// It listed the folder at the log's path, which can be another one.
			if lost := a.guard(); lost != nil {
				return lost
			}
		}
		full := errors.Is(err, errFull)
		if full {
			a.markFull(err)
		}
		if !full || !a.takes(scope, int64(len(p.data))) {
			if full {
				a.lose(scope, batch)
				return errStorageFull
			}
			if err == nil {
				err = a.rotate()
			}
			if err != nil {
				if lost := a.cut(err); lost != nil {
					return lost
				}
				a.lose(scope, batch)
				return a.failWrite(err, reasonRotation)
			}
			a.moveHealth(healthFull, healthWriting)
			p = a.prepare(p.data[:0], lost, batch)
		}
	}
	if err := a.validate(&p); err != nil {
		return err
	}
	if err := a.extend(&p, a.releaseReserve); err != nil {
		if errors.Is(err, errLate) || errors.Is(err, errRefused) {
			return err // nothing was written, and the file is sound
		}
		if a.astray(err) {
			return err
		}
		a.lose(scope, batch)
		if spaceError(err) {
			return a.enterNoSpace(err)
		}
		return a.failWrite(err, reasonSync)
	}
	a.publish(&p, batch, scope, lost)
	return nil
}

// bound starts a replacement file with the records that name the files in doubt,
// the oldest first. write saves them; the log stays unavailable.
func (a *AuditLog) bound(write func([]*auditEntry, batchScope) error) error {
	if a.downReason == "" {
		return nil
	}
	e := replacedRecord(a.downReason, a.suspect, a.suspectEnd)
	e.Lost = a.lost.Load()
	e.DurationMS = float64(time.Since(a.downSince)) / float64(time.Millisecond)
	batch := []*auditEntry{{event: a.stamp(e)}}
	for _, d := range a.later {
		batch = append(batch, &auditEntry{event: a.stamp(replacedRecord(d.Reason, d.File, d.End))})
	}
	// A batch holds at most BatchSize of them; the last one ends the doubt.
	for ; len(batch) > BatchSize; batch = batch[BatchSize:] {
		if err := write(batch[:BatchSize], internalBatch); err != nil {
			return err
		}
	}
	if err := write(batch, recoveryBatch); err != nil {
		return err
	}
	a.spaceSince = time.Now() // these records count the time until now
	return nil
}

// validate fails the log for a batch that no later attempt can write. Even a
// repair, or an eviction using reserved space, must leave the file readable.
func (a *AuditLog) validate(p *prepared) error {
	if p.err == nil && p.end > largestFile {
		p.err = fmt.Errorf("%w: a batch would end at %d, past the largest readable file", errAuditFailed, p.end)
	}
	if p.err != nil && !errors.Is(p.err, errUnsigned) {
		a.Fail(p.err)
	}
	return p.err
}

func (a *AuditLog) extend(p *prepared, release func() bool) error {
	err := a.persist(p.data)
	if err == nil || !spaceError(err) {
		return err
	}
	return a.retry(a.file, err, func() error { return a.exact(p.data) }, release)
}
