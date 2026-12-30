// Writing the active file: zero-filling ahead of the writer, writing in place
// at the logical end, and trimming the zero tail at rotation and close.
//
// On ext4 an append changes the file's size and allocation, so every sync
// commits the journal. Writing into blocks already zero-filled and synced
// changes neither, so fdatasync flushes only the data (the technique of
// PostgreSQL's wal_init_zero). The file is filled in steps of fillStep, so
// the zero tail, and a reader's skip past it, stays within one step.

package audit

import (
	"errors"
	"os"
	"runtime"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

const fillStep = 1 << 20

// prefillSupported reports whether zero-filling ahead of the writer pays:
// only Linux's fdatasync leaves the file's size and allocation unchanged;
// a zero-filled file showed no gain on other systems.
const prefillSupported = runtime.GOOS == "linux"

func (a *AuditLog) persist(data []byte) error {
	return a.attempt(data, a.prefill && a.currentHealth() != healthNoSpace)
}

func (a *AuditLog) exact(data []byte) error {
	return a.attempt(data, false)
}

func (a *AuditLog) attempt(data []byte, fill bool) error {
	if err := a.checkOwner(); err != nil {
		return syncError{err}
	}
	end := a.size + int64(len(data))
	flush := (*os.File).Sync
	// Recovery and eviction may have only enough space for the records.
	if fill {
		if err := a.reserve(end); err != nil {
			return err
		}
		flush = securitylog.SyncData
	}
	if !a.startBy.IsZero() {
		if !time.Now().Before(a.startBy) {
			return errLate
		}
		// A record refused until now comes before the closing write, a later one after.
		if !a.refused.none() {
			return errRefused
		}
		a.startBy = time.Time{} // begun: the attempt is finished
	}
	return fault.WriteAudit(a.file, data, a.size, func(file *os.File) error {
		if err := flush(file); err != nil {
			return syncError{err}
		}
		return nil
	})
}

// zeros is written in place of new zero buffers at every fill step; it is
// never written to, so its pages stay the shared zero page until read.
var zeros [fillStep]byte

// reserve zero-fills the file up to the fillStep boundary past need, but not
// past the file size limit unless need is, and syncs the zeros, so the
// records written into them change no size.
func (a *AuditLog) reserve(need int64) error {
	if !a.prefill || need <= a.filled {
		return nil
	}
	target := min((need+fillStep-1)/fillStep*fillStep, max(a.maxBytes, need))
	for at := a.filled; at < target; {
		n, err := fault.FillAudit(a.file, zeros[:min(int64(fillStep), target-at)], at)
		if err != nil {
			return err
		}
		at += int64(n)
	}
	if err := securitylog.SyncData(a.file); err != nil {
		return syncError{err}
	}
	a.filled = target
	return nil
}

type rollbackFile interface {
	Truncate(int64) error
	Sync() error
}

// Even the last failed attempt must leave a durable committed prefix.
func (a *AuditLog) retry(file rollbackFile, err error, exact func() error, release func() bool) error {
	for attempt := 0; spaceError(err); attempt++ {
		if failure := a.rollback(file); failure != nil {
			return syncError{errors.Join(err, failure)}
		}
		if attempt > 1 || attempt == 1 && !release() {
			break
		}
		err = exact()
	}
	return err
}

// rollback cuts file back to its last committed byte and syncs the cut. Without the log's
// lock the next owner may have records there, so the cut waits until the lock is back.
func (a *AuditLog) rollback(file rollbackFile) error {
	if err := a.checkOwner(); err != nil {
		a.dirty = true
		return err
	}
	if err := file.Truncate(a.size); err != nil {
		return err
	}
	if err := errors.Join(file.Sync(), fault.AuditRollbackFault()); err != nil {
		return err
	}
	a.filled = a.size
	return nil
}

// trim truncates the file to end, its logical end, and syncs the new size,
// so a rotated or closed file holds no zero tail. Past that end of a log that
// lost its lock the next owner has its records.
func (a *AuditLog) trim(end int64) error {
	info, err := a.file.Stat()
	if err != nil {
		return err
	}
	if info.Size() == end {
		return nil
	}
	if err := a.checkOwner(); err != nil {
		return err
	}
	if err := a.file.Truncate(end); err != nil {
		return err
	}
	a.filled = end
	return a.file.Sync()
}

// closeFile trims the active file to the end its content shows, which after
// a failed write includes the partial record, left for inspection as an
// append leaves it, and closes it.
func (a *AuditLog) closeFile() error {
	end, err := End(a.file)
	if err == nil {
		err = a.trim(end)
	}
	return errors.Join(err, a.closer(a.file))
}
