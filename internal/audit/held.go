// A log whose folder or lock file is not its own any more: another folder at its path, or
// a lock file that was replaced. The log changes nothing in either place. It keeps its
// open file, the batch that the writer had taken and the queue behind it, looks for its
// own folder and lock each second, and then goes on where it was.

package audit

import (
	"errors"
	"log/slog"
)

// absence is what the writer keeps while the log has lost its folder or lock.
type absence struct {
	before  logHealth     // the state that the log goes back to
	missing error         // the check that failed
	dirty   bool          // a rollback was cut short: the file can hold bytes past its logical end
	held    []*auditEntry // taken, not in the file, and written first once the log can write
}

// guard is checkOwner for the writer: a loss moves the log to healthLost, which only
// regain ends.
func (a *AuditLog) guard() error {
	if a.currentHealth() == healthLost {
		return a.missing
	}
	err := a.checkOwner()
	a.astray(err)
	return err
}

// astray reports whether err says that the folder or lock is not the log's own, and then
// moves the log to healthLost.
func (a *AuditLog) astray(err error) bool {
	if !errors.Is(err, errIdentity) {
		return false
	}
	from := a.currentHealth()
	if from == healthLost {
		return true
	}
	before := from
	switch {
	case a.unopened(), from == healthNoSpace:
	case a.downReason != "":
		before = healthDown
	case from == healthDown, from == healthOpening:
		// The file is sound; only records that the start owes are not saved.
		before = healthWriting
	}
	a.before, a.missing = before, err
	if a.moveHealth(from, healthLost) {
		diagnose(slog.LevelError, "audit log folder or lock changed; protected admission refused until its own are back", "path", a.path, "error", err)
	}
	return true
}

// cut returns the loss that made a rotation fail with err, or nil when there is none.
// A rotation that had begun leaves a file that a replacement must name.
func (a *AuditLog) cut(err error) error {
	if !errors.Is(err, errIdentity) {
		lost := a.checkOwner()
		if lost == nil {
			return nil
		}
		a.distrust(reasonRotation)
		err = lost
	}
	a.astray(err)
	return err
}

// regain takes the log back to the state before the loss once its own folder and lock
// are there again. A file that cannot be cut back to its logical end is replaced.
func (a *AuditLog) regain() bool {
	if a.checkOwner() != nil {
		return false
	}
	if a.dirty {
		a.dirty = false
		err := a.rollback(a.file)
		if errors.Is(err, errIdentity) {
			return false
		}
		if err != nil {
			a.distrust(reasonSync)
			a.before = healthDown
		}
	}
	if !a.moveHealth(healthLost, a.before) {
		return false
	}
	diagnose(slog.LevelInfo, "audit log has its own folder and lock again", "path", a.path)
	a.archive.signal()
	return true
}

// parked reports whether the queue waits: the log has no file that it may write to, or a
// held batch goes first.
func (a *AuditLog) parked() bool {
	return a.unopened() || a.currentHealth() == healthLost || a.held != nil
}

// answer settles a batch of the queue. One that the lost folder or lock kept out of the
// file is held instead, still accepted and in its queue places, and as a copy, because
// run uses its slice again.
func (a *AuditLog) answer(batch []*auditEntry, err error) {
	if errors.Is(err, errIdentity) {
		a.held = append(a.held, batch...)
		return
	}
	a.settle(batch, err)
}

// writeHeld writes what is held once the log takes records again. A stop can have added
// more than one batch.
func (a *AuditLog) writeHeld() {
	for a.held != nil {
		switch a.currentHealth() {
		case healthLost, healthDown, healthNoSpace, healthOpening, healthConflict:
			return
		case healthWriting, healthFull, healthFailed:
		}
		batch := a.held[:min(len(a.held), BatchSize)]
		err := a.write(batch, countedBatch)
		if errors.Is(err, errIdentity) {
			return
		}
		a.held = a.held[len(batch):]
		if len(a.held) == 0 {
			a.held = nil
		}
		a.settle(batch, err)
	}
}
