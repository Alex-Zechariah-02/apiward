// Replacing the active file after a failed sync, write or rotation, without
// a restart. After a failed sync the kernel may have dropped the pages
// written since the last good one, and Linux reports a writeback error only
// once per open file, so nothing later written to that file proves durable
// (PostgreSQL stops and replays its log for this reason). The writer
// therefore closes the suspect file, keeps it as a rotated file, opens a new
// active file under a new run ID (as a restart does, so verification counts
// the suspect file's unsynced tail as unchained, not altered) and writes
// audit.recovered first, naming the suspect file and the end of its last
// synced batch. Admission is refused only until that record and what the start
// still owes are synced; while the replacement fails the writer tries again
// every spaceRetry.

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

	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// errDown refuses a batch while the active file is being replaced; like a
// batch refused for want of space, its events leave the accepted count and
// those nobody waits for are counted as lost.
var errDown = fmt.Errorf("%w: the audit file is being replaced", errAuditFailed)

func (a *AuditLog) failWrite(err error, reason string) error {
	from := a.currentHealth()
	if from != healthDown && !a.moveHealth(from, healthDown) {
		return errDown
	}
	a.distrust(reason)
	if from == healthDown {
		return errDown // the retry replaces this file too
	}
	diagnose(slog.LevelError, "audit file failed; replacing it, protected admission refused until the new file is written", "reason", reason, "error", err)
	// A disk that keeps failing gets a new file once per spaceRetry, not
	// one per failed batch.
	if time.Since(a.replaced) >= spaceRetry {
		a.replace()
	}
	return errDown
}

// distrust makes the active file one that a replacement must follow and name.
func (a *AuditLog) distrust(reason string) {
	if a.downReason == "" {
		a.downSince, a.downReason = time.Now(), reason
		if !a.fresh && (a.file != nil || a.marker == "") {
			a.suspect, a.suspectEnd = filepath.Base(a.path), a.size
		}
	} else if !a.fresh && a.file != nil {
		// The replacement holds synced startup records before the batch that failed.
		a.later = append(a.later, Doubt{filepath.Base(a.path), reason, a.size})
	}
}

func (a *AuditLog) replace() {
	// The pause before the next attempt starts when this one has returned.
	defer func() { a.replaced = time.Now() }()
	err := a.reopen()
	if spaceError(err) {
		a.releaseReserve()
		err = a.reopen()
	}
	if err != nil {
		if a.guard() != nil {
			return
		}
		if spaceError(err) {
			a.noteSpace(err)
		}
		diagnose(slog.LevelError, "audit file not replaced yet; retrying", "error", err)
		return
	}
	a.resume()
}

func (a *AuditLog) resume() {
	from := a.currentHealth()
	if from != healthDown && from != healthNoSpace {
		return
	}
	if a.guard() != nil {
		return
	}
	replaced, suspect, end := a.downReason != "", a.suspect, a.suspectEnd
	if err := a.bound(a.writeBatch); err != nil {
		return
	}
	if err := a.flushStartup(startupBatch); err != nil {
		// The new file is sound and only lacks room, so another one would not help.
		if from == healthDown && errors.Is(err, errStorageFull) && a.moveHealth(from, healthWriting) {
			a.markFull(err)
			a.archive.signal()
		}
		return
	}
	off := time.Since(a.spaceSince)
	if !replaced {
		e := spaceRecord()
		e.Lost = a.lost.Load()
		e.DurationMS = float64(off) / float64(time.Millisecond)
		if err := a.writeBatch([]*auditEntry{{event: a.stamp(e)}}, recoveryBatch); err != nil {
			return
		}
	}
	if !a.moveHealth(from, healthWriting) {
		return
	}
	a.spaceSettled.Store(a.spaceFails.Load())
	// Not before: an eviction that fails in a file just opened would wake the
	// archiver to try again at once.
	a.archive.signal()
	if replaced {
		diagnose(slog.LevelInfo, "audit file replaced; protected admission resumed", "suspect", suspect, "synced_end", end)
		return
	}
	diagnose(slog.LevelInfo, "audit log has space again; protected admission resumed", "off", off.String())
}

// reopen closes the active file and moves it aside: a file this recovery
// opened that holds no synced record is deleted, any other is renamed as a
// rotated file, the one the next file's marker names. It then opens a new
// active file under a new run ID with an empty chain.
func (a *AuditLog) reopen() error {
	a.turn.Lock()
	defer a.turn.Unlock()
	defer a.publishUsage()
	if err := a.checkOwner(); err != nil {
		return err
	}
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
	if err := a.adopt(file); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := securitylog.SyncDir(filepath.Dir(a.path)); err != nil {
		return errors.Join(err, file.Close())
	}
	a.file, a.size, a.filled, a.floor, a.spare = file, 0, 0, 0, false
	a.boot = NewRequestID()[:16]
	clear(a.head[:])
	return nil
}

// adopt makes the file just created at the active path the log's own before
// anything else can fail: a later attempt deletes or renames no other file.
func (a *AuditLog) adopt(file *os.File) error {
	created, err := file.Stat()
	if err != nil {
		return err
	}
	os.SameFile(created, created)
	a.activeInfo, a.fresh = created, true
	if a.owner == nil {
		return nil
	}
	return a.owner.Accept(file)
}

// setAside moves the active file away. Any other file at its path stays there,
// and the log stays down until it is gone.
func (a *AuditLog) setAside() error {
	info, err := os.Lstat(a.path)
	if errors.Is(err, fs.ErrNotExist) {
		a.activeInfo = nil
		return nil
	}
	if err != nil {
		return err
	}
	if a.activeInfo == nil || !os.SameFile(a.activeInfo, info) {
		return fmt.Errorf("%s changed before it could be moved aside", a.path)
	}
	if a.fresh {
		if err := os.Remove(a.path); err != nil {
			return err
		}
		a.activeInfo = nil
		return securitylog.SyncDir(filepath.Dir(a.path))
	}
	rotated, err := a.freeName(time.Now())
	if err != nil {
		return err
	}
	if err := securitylog.Rename(a.path, rotated); err != nil {
		return err
	}
	a.activeInfo = nil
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
	for i := range a.later {
		if a.later[i].File == filepath.Base(a.path) {
			a.later[i].File = a.marker
		}
	}
	a.rotated++
	a.rotatedBytes += info.Size()
	return nil
}

// rotate trims the active file to its logical end, closes it, renames it to
// the next rotated name, opens a new active file and wakes the archiver;
// makeRoom has checked there is room for it. Every batch was synced when written, so closing loses nothing,
// and the trim is synced before the rename, so a rotated file never carries
// a zero tail.
func (a *AuditLog) rotate() error {
	a.turn.Lock()
	defer a.turn.Unlock()
	if err := a.checkOwner(); err != nil {
		return err
	}
	closed := a.size
	if err := a.trim(closed); err != nil {
		return err
	}
	err := a.file.Close()
	a.file = nil
	if err != nil {
		return err
	}
	rotated, err := a.freeName(time.Now())
	if err != nil {
		return err
	}
	info, err := os.Lstat(a.path)
	if err != nil {
		return err
	}
	if a.activeInfo == nil || !os.SameFile(a.activeInfo, info) {
		return fmt.Errorf("%s changed before it could be rotated", a.path)
	}
	if err := securitylog.Rename(a.path, rotated); err != nil {
		return err
	}
	a.activeInfo = nil
	fault.CrashPoint("audit-after-rename")
	// From the rename on the closed file is rotated whatever follows: counted,
	// named by the next file's marker and, should the next file fail, the
	// file the recovery names, every batch in it synced.
	name := filepath.Base(rotated)
	a.rotated++
	a.rotatedBytes += closed
	a.marker = name
	if a.downReason == "" {
		a.suspect, a.suspectEnd = name, closed
	}
	a.size, a.filled, a.floor, a.spare = 0, 0, 0, false
	a.publishUsage()
	// 0600 keeps a new audit file readable and writable only by the gateway's user.
	file, err := a.openFile(a.path, os.O_CREATE|os.O_EXCL|os.O_RDWR, fileMode)
	if err != nil {
		return err
	}
	if err := a.adopt(file); err != nil {
		return errors.Join(err, file.Close())
	}
	a.file = file
	// The rename and the new file are durable before any record goes in it.
	if err := securitylog.SyncDir(filepath.Dir(a.path)); err != nil {
		return err
	}
	a.archive.signal()
	return nil
}
