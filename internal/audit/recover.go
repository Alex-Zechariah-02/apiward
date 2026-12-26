// Replacing the active file after a failed sync, write or rotation, without
// a restart. After a failed sync the kernel may have dropped the pages
// written since the last good one, and Linux reports a writeback error only
// once per open file, so nothing later written to that file proves durable
// (PostgreSQL stops and replays its log for this reason). The writer
// therefore closes the suspect file, keeps it as a rotated file, opens a new
// active file under a new run ID (as a restart does, so verification counts
// the suspect file's unsynced tail as unchained, not altered) and writes
// audit.recovered naming the suspect file and the end of its last synced
// batch. Admission is refused only until that record is synced; while the
// replacement fails the writer tries again every spaceRetry.

package audit

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// errDown refuses a batch while the active file is being replaced; like a
// batch refused for want of space, its events leave the accepted count and
// those nobody waits for are counted as lost.
var errDown = fmt.Errorf("%w: the audit file is being replaced", errAuditFailed)

func (a *AuditLog) failWrite(err error, reason string) error {
	if !a.moveHealth(a.currentHealth(), healthDown) {
		return errDown
	}
	if a.downReason == "" {
		a.downSince, a.downReason = time.Now(), reason
		if !a.fresh && (a.file != nil || a.marker == "") {
			a.suspect, a.suspectEnd = filepath.Base(a.path), a.size
		}
	}
	slog.Error("audit file failed; replacing it, protected admission refused until the new file is written", "reason", reason, "error", err)
	// A disk that keeps failing gets a new file once per spaceRetry, not
	// one per failed batch.
	if time.Since(a.replaced) >= spaceRetry {
		a.replace()
	}
	return errDown
}

func (a *AuditLog) replace() {
	a.replaced = time.Now()
	err := a.reopen()
	if spaceError(err) {
		a.releaseReserve()
		err = a.reopen()
	}
	if err != nil {
		if spaceError(err) {
			a.noteSpace(err)
		}
		slog.Error("audit file not replaced yet; retrying", "error", err)
		return
	}
	a.resume()
}

func (a *AuditLog) resume() {
	from := a.currentHealth()
	if from != healthDown && from != healthNoSpace {
		return
	}
	if err := a.flushStartup(internalBatch); err != nil {
		return
	}
	since := a.spaceSince
	replacement := a.downReason != ""
	e := spaceRecord()
	if replacement {
		since = a.downSince
		e = replacedRecord(a.downReason, a.suspect, a.suspectEnd)
	}
	e.Lost = a.lost.Load()
	off := time.Since(since)
	e.DurationMS = float64(off) / float64(time.Millisecond)
	if err := a.writeBatch([]*auditEntry{{event: a.stamp(e)}}, internalBatch); err != nil {
		return
	}
	if replacement {
		a.downSince = time.Time{}
		a.downReason, a.suspect, a.suspectEnd = "", "", 0
		a.recoveries.Add(1)
	}
	if !a.moveHealth(from, healthWriting) {
		return
	}
	a.spaceSettled.Store(a.spaceFails.Load())
	if replacement {
		// Not before: an eviction that fails in a file just opened would wake the
		// archiver to try again at once.
		a.archive.signal()
		slog.Info("audit file replaced; protected admission resumed", "suspect", e.File, "synced_end", e.Offset)
		return
	}
	slog.Info("audit log has space again; protected admission resumed", "off", off.String())
}

// reopen closes the active file and moves it aside: a file this recovery
// opened that holds no synced record is deleted, any other is renamed as a
// rotated file, the one the next file's marker names. It then opens a new
// active file under a new run ID with an empty chain.
func (a *AuditLog) reopen() error {
	a.turn.Lock()
	defer a.turn.Unlock()
	if a.file != nil {
		err := a.file.Close()
		a.file = nil
		if err != nil && !errors.Is(err, fs.ErrClosed) {
			return err
		}
	}
	if err := a.setAside(); err != nil {
		return err
	}
	// 0600 keeps a new audit file readable and writable only by the gateway's user.
	file, err := a.openFile(a.path, os.O_CREATE|os.O_EXCL|os.O_RDWR, fileMode)
	if err != nil {
		return err
	}
	a.fresh = true
	if err := securitylog.SyncDir(filepath.Dir(a.path)); err != nil {
		return errors.Join(err, file.Close())
	}
	a.file, a.size, a.filled, a.floor, a.spare = file, 0, 0, 0, false
	a.boot = NewRequestID()[:16]
	clear(a.head[:])
	a.publishUsage()
	return nil
}

func (a *AuditLog) setAside() error {
	info, err := os.Lstat(a.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if a.fresh {
		return errors.Join(os.Remove(a.path), securitylog.SyncDir(filepath.Dir(a.path)))
	}
	rotated, err := a.freeName(time.Now())
	if err != nil {
		return err
	}
	if err := securitylog.Rename(a.path, rotated); err != nil {
		return err
	}
	a.marker = filepath.Base(rotated)
	if a.repair != nil {
		// The torn line needs no terminator in a file that is closed.
		a.repair.event.File = a.marker
		a.startup = slices.Insert(a.startup, 0, a.repair)
		a.repair = nil
	}
	if a.suspect == filepath.Base(a.path) {
		a.suspect = a.marker
	}
	a.rotated++
	a.rotatedBytes += info.Size()
	return nil
}
