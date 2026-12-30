// Opening the log: an attempt takes the log's lock, reads what its folder holds,
// opens the active file and only then changes it. start makes the first attempt and
// the writer the later ones, one each second, so a gateway starts without a log that
// it cannot open yet and refuses protected requests until it can. Another process's
// log, an unsafe file and a later version's log end the start instead.

package audit

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// errNotOpen refuses work of a log that has no active file yet.
var errNotOpen = fmt.Errorf("%w: not open", errAuditFailed)

// opening is what the log knows of its way to the first active file, and of the
// records that must be saved before the first request.
type opening struct {
	attempt func() error          // a later attempt; only the writer calls it
	cause   atomic.Pointer[error] // why the last attempt failed, nil once the log is open
	refused chan struct{}         // closed when a later attempt is refused for good
	last    chan struct{}         // closed once a stop lets no more records in
	wake    chan struct{}         // tells the writer that records were handed over
	owed    atomic.Int64          // records of the start that are not saved yet
	// contested: the active file is in a conflict, so this run adds nothing to it (seal).
	contested bool
	// mu guards the fields below, and the log's path and archiver until it is open. It
	// is held during no file operation, and nothing else is locked under it.
	mu      sync.Mutex
	stopped bool          // a stop has begun
	handed  []*auditEntry // records of the start that the writer has not taken yet
	saved   chan struct{} // closed once none are owed; nil while nobody waits for it
}

// start makes the first attempt to open the log and starts its writer. An error that
// no later attempt can mend, or another owner, leaves a failed log without a writer.
func (a *AuditLog) start(s Settings, owner *securitylog.Owner) {
	a.owner = owner
	a.arm(s)
	err := a.begin(s)
	if Fatal(err) {
		a.Fail(fmt.Errorf("opening audit log: %w", err))
		// No worker was started, so the lock goes back now.
		err = errors.Join(err, a.release())
		a.opening.cause.Store(&err)
		close(a.done)
		return
	}
	a.await(err)
	go a.run()
}

// arm makes a new log one that is not open and that its writer can open.
func (a *AuditLog) arm(s Settings) {
	a.health.Store(int32(healthOpening))
	a.opening.attempt = func() error { return a.begin(s) }
}

// OpenLater is a log that did not open for cause, which a later attempt can mend. Its
// writer makes the next one.
func OpenLater(path string, cause error, s Settings) *AuditLog {
	a := newLog(path, s)
	a.arm(s)
	a.await(cause)
	go a.run()
	return a
}

// Own takes the lock of the log at path once check, nil for none, has accepted the
// names. An error of the disk can pass later; any other one of check is final.
func Own(path string, check func() error) (*securitylog.Owner, error) {
	if check != nil {
		if err := check(); err != nil {
			if _, disk := errors.AsType[*fs.PathError](err); disk {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %w", securitylog.ErrUnsafe, err)
		}
	}
	return securitylog.Own(path)
}

// Fatal reports an error of the first attempt that ends the start: another owner, or
// a log that no later attempt can open.
func Fatal(err error) bool { return errors.Is(err, securitylog.ErrHeld) || final(err) }

// final reports an error that no later attempt can mend.
func final(err error) bool {
	_, newer := errors.AsType[*SchemaError](err)
	return newer || errors.Is(err, securitylog.ErrUnsafe)
}

// begin is one attempt. It reads everything before its first change of the active
// file, so an attempt that fails with an error has changed none. The lock stays the
// log's between attempts.
func (a *AuditLog) begin(s Settings) error {
	if err := a.own(s.CheckPath); err != nil {
		return err
	}
	files, err := a.survey(s.Archive)
	if err != nil {
		// Another folder at the path refuses nothing for good: it is not the log's own.
		if lost := a.checkOwner(); lost != nil {
			err = lost
		}
		if a.file != nil {
			err = errors.Join(err, a.file.Close())
			a.file = nil
		}
		return err
	}
	a.expose(files, s)
	if a.settleEnd() == nil && a.seal() == nil && a.flushStartup(startupBatch) == nil {
		a.moveHealth(healthOpening, healthWriting)
	}
	// Also for a log that cannot write yet: the archiver makes room.
	if a.archive != nil {
		a.archive.checked = true
		go a.archive.run()
	}
	return nil
}

// own takes the log's lock, or checks the one it has.
func (a *AuditLog) own(check func() error) error {
	if a.owner != nil {
		return a.checkOwner()
	}
	owner, err := Own(a.path, check)
	if err != nil {
		return err
	}
	a.owner = owner
	a.opening.mu.Lock()
	a.path = owner.Path()
	a.opening.mu.Unlock()
	a.moveHealth(healthConflict, healthOpening)
	return nil
}

// survey opens the active file and reads the log up to the records that the start
// owes. It returns the rotated files.
func (a *AuditLog) survey(archive string) ([]securitylog.File, error) {
	if err := a.refuseNewer(archive); err != nil {
		return nil, err
	}
	incomplete, err := a.openActive()
	if err != nil {
		return nil, err
	}
	files, history, err := startFiles(a.path, archive)
	if err != nil {
		return nil, err
	}
	if err := a.rise(files); err != nil {
		return nil, err
	}
	return files, a.findOwed(incomplete, archiveOf(a.path, archive), history...)
}

// expose gives the opened log its archiver and its readers. A stop that has begun
// waits for no archiver, so the next start archives what is left.
func (a *AuditLog) expose(files []securitylog.File, s Settings) {
	if a.size == 0 && len(files) > 0 {
		a.marker = files[len(files)-1].Plain()
		a.fresh = true
	}
	if s.Reserve > 0 {
		a.reservePath = reserveName(a.path)
		a.evictReservePath = evictReserveName(a.path)
	}
	if s.Archive != "" && !s.Passive {
		r := newArchiver(a, s.Storage)
		a.opening.mu.Lock()
		if !a.opening.stopped {
			a.archive = r
		}
		a.opening.mu.Unlock()
	}
	a.owe()
	a.publishUsage()
	if a.opening.cause.Swap(nil) != nil {
		diagnose(slog.LevelInfo, "audit log open", "path", a.path)
	}
}

// await notes why an attempt did not open the log, told once for each cause, and the
// state in which the writer waits for the next one.
func (a *AuditLog) await(err error) {
	if err == nil {
		return
	}
	known, state := a.OpenErr(), a.currentHealth()
	news := known == nil || known.Error() != err.Error()
	if news {
		a.opening.cause.Store(&err)
	}
	if final(err) {
		a.Fail(fmt.Errorf("opening audit log: %w", err))
		close(a.opening.refused)
		return
	}
	if a.astray(err) {
		return
	}
	if news {
		diagnose(slog.LevelError, "audit log not open; protected admission refused until it is", "path", a.path, "error", err)
	}
	if errors.Is(err, securitylog.ErrHeld) {
		a.moveHealth(state, healthConflict)
	} else {
		a.moveHealth(state, healthOpening)
	}
}

// OpenErr is why the log is not open, nil once it is.
func (a *AuditLog) OpenErr() error {
	if cause := a.opening.cause.Load(); cause != nil {
		return *cause
	}
	return nil
}

// Refused is closed when a later attempt meets a log that no attempt can open.
// OpenErr then says why.
func (a *AuditLog) Refused() <-chan struct{} { return a.opening.refused }

// unopened reports whether the log has never had an active file.
func (a *AuditLog) unopened() bool { return a.opening.cause.Load() != nil }

// view is what other goroutines than the writer's read of a log that can still be
// opening: its path and its archiver, nil before one runs.
func (a *AuditLog) view() (string, *archiver) {
	a.opening.mu.Lock()
	defer a.opening.mu.Unlock()
	return a.path, a.archive
}

// settleEnd is the first change of an opened file: it removes what follows the last
// record and syncs what the file already holds, which a stopped process can have left
// unsynced. No later sync proves a file that failed one, so any failure here, also for
// want of space, replaces the file.
func (a *AuditLog) settleEnd() error {
	// 0600 keeps the audit file readable and writable only by the gateway's user, also
	// one that an earlier version or an operator left with a wider mode.
	err := a.file.Chmod(fileMode)
	if err == nil {
		err = securitylog.SyncDir(filepath.Dir(a.path))
	}
	if err == nil {
		err = a.trim(a.size)
	}
	if err == nil {
		err = a.syncer(a.file)
	}
	if err == nil {
		err = a.unmoved()
	}
	if err != nil {
		return a.failWrite(err, reasonSync)
	}
	return nil
}

// unmoved returns an error unless the active file still has the length that the log
// knows and its name.
func (a *AuditLog) unmoved() error {
	info, err := a.file.Stat()
	if err != nil {
		return err
	}
	named, err := os.Lstat(a.path)
	if err != nil {
		return err
	}
	if info.Size() != a.size || !os.SameFile(info, named) {
		return fmt.Errorf("%s changed while it was opened", a.path)
	}
	return nil
}
