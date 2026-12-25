// A file system without space: the writer first releases the reserve file
// and writes again (reserve.go); without one, the log refuses admission,
// fail closed, and retries until a write and its sync succeed again. A
// failed sync, or any other write error, replaces the active file instead
// (recover.go): after a failed sync the kernel may have dropped the written
// pages, so a later success in the same file would not prove them durable.

package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// spaceRetry is how often a log without file-system space retries a write:
// often enough that admission resumes within a second of space returning.
const spaceRetry = time.Second

// errNoSpace refuses a batch while the file system has no space for it.
var errNoSpace = fmt.Errorf("%w: no space left for the audit log", errAuditFailed)

func (a *AuditLog) enterNoSpace(err error) error {
	if failure := a.rollback(err); failure != nil {
		return failure
	}
	a.noteSpace(err)
	return errNoSpace
}

func (a *AuditLog) noteSpace(err error) {
	if a.markSpace() {
		slog.Error("audit log has no space; protected admission refused until space returns", "error", err)
	}
	a.spaceFails.Add(1)
	a.archive.signal()
}

func (a *AuditLog) markSpace() bool {
	if a.file == nil || !a.moveHealth(a.currentHealth(), healthNoSpace) {
		return false
	}
	a.spaceSince = time.Now()
	return true
}

// commitEviction writes and syncs an audit.evicted record, using the eviction
// reserve when the log is refusing admissions for want of space (noSpace).
// Only eviction records call commitEviction.
func (a *AuditLog) commitEviction(ctx context.Context, e Event, answers uint64) error {
	if e.Kind != KindEvicted {
		return errAuditFailed
	}
	if a.currentHealth() == healthFailed {
		return errAuditFailed
	}
	a.mu.RLock()
	closing := a.closing
	a.mu.RUnlock()
	if closing {
		return errAuditFailed
	}
	entry := &auditEntry{event: a.stamp(e), done: make(chan error, 1), answers: answers}
	// Close closes only the queue, so this send needs no lock, and it can wait
	// for as long as the writer is held.
	select {
	case a.evictCh <- entry:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-entry.done:
		return err
	case <-ctx.Done():
		if entry.state.CompareAndSwap(entryQueued, entryWithdrawn) {
			return ctx.Err()
		}
		// The writer took the record; its answer decides whether the file may go.
		return <-entry.done
	}
}

// Only the archiver's eviction record may spend the eviction reserve.
func (a *AuditLog) writeEviction(entry *auditEntry) error {
	// Recovery runs on this goroutine too, so it cannot settle the failure
	// between this check and the record.
	if entry.answers != 0 && entry.answers <= a.spaceSettled.Load() {
		return errSettled
	}
	state := a.currentHealth()
	switch state {
	case healthFailed:
		return errAuditFailed
	case healthDown, healthNoSpace:
	case healthWriting, healthFull:
		err := a.writeBatch([]*auditEntry{entry}, internalBatch)
		if err == nil || a.currentHealth() != healthNoSpace {
			return err
		}
	}
	a.releaseEvictReserve()
	if state == healthDown || a.file == nil {
		if err := a.reopen(); err != nil {
			return err
		}
		a.markSpace()
	}
	if a.currentHealth() != healthNoSpace {
		return errAuditFailed
	}
	if a.repair != nil {
		if err := a.flushStartup(); err != nil {
			return err
		}
	}
	mark := a.seq
	buffer := a.encode(a.encoded[:0], 0, []*auditEntry{entry})
	// The reserve for ordinary records stays: only its own was released.
	keep := func() bool { return false }
	if err := a.extend(buffer, mark, keep); err != nil {
		if !spaceError(err) {
			return a.failWrite(err, reasonSync)
		}
		if failure := a.rollback(err); failure != nil {
			return failure
		}
		return err
	}
	return nil
}

func (a *AuditLog) retrySpace() {
	if a.file == nil {
		a.replace()
		return
	}
	a.resume()
}

// syncError marks an error of a sync rather than of a write.
type syncError struct{ err error }

func (e syncError) Error() string { return e.err.Error() }
func (e syncError) Unwrap() error { return e.err }

// spaceError reports whether err is a write refused for want of space, which
// a later write may pass; a failed sync is never one.
func spaceError(err error) bool {
	var failedSync syncError
	return !errors.As(err, &failedSync) && securitylog.NoSpace(err)
}
