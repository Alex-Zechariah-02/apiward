// Whether the archive folder is the log's own and works: a small write test at each
// pass, and the copies themselves.

package audit

import (
	"errors"
	"log/slog"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// check asks whether the archive works, at the start of a pass. The write test is
// small, so while copies fail it alone does not make the archive usable again.
func (r *archiver) check() {
	cause := r.probe()
	if r.ctx.Err() != nil {
		return
	}
	if cause == nil {
		cause = r.failed
	} else {
		r.failed = nil
	}
	r.note(cause)
}

// fail makes the archive unusable until a copy into it works.
func (r *archiver) fail(cause error) {
	r.failed = cause
	r.note(cause)
}

// works notes a copy that worked, and lets the files that rest for the archive's
// fault go on.
func (r *archiver) works() {
	r.missed = ""
	if r.failed == nil {
		return
	}
	r.failed = nil
	r.note(nil)
	for _, p := range r.recorded {
		if p.state == fileNew {
			p.next = time.Time{}
		}
	}
}

// miss notes a copy of f that failed although the folders pass their test. One
// file can be at fault itself; two in a row are the archive's fault.
func (r *archiver) miss(f securitylog.File, cause error) {
	if r.missed != "" && r.missed != f.Name {
		r.fail(cause)
	}
	r.missed = f.Name
}

// takes reports whether a copy of a file is tried. While copies fail, only a file
// that cannot be compressed in the log folder instead is, to see whether they work
// again.
func (r *archiver) takes(moves bool) bool {
	return r.usable.Load() || r.failed != nil && moves
}

// probe checks that the archive folder is the log's own, can be listed
// and takes a synced write: unlisted files escape the archive budget and eviction.
func (r *archiver) probe() error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	if err := r.own.Claim(); err != nil {
		return err
	}
	if err := r.ctx.Err(); err != nil {
		return err
	}
	if err := r.measureArchive(); err != nil {
		return err
	}
	if err := r.ctx.Err(); err != nil {
		return err
	}
	root, err := r.own.Open()
	if err != nil {
		return err
	}
	return errors.Join(securitylog.Probe(root), root.Close())
}

// note publishes the archive's health, nil err meaning usable, and logs each
// change once with its cause. An archive that turns out to be away after
// another failure is a change too: only that cause says what the operator does.
func (r *archiver) note(err error) {
	usable := err == nil
	wasUsable := r.usable.Swap(usable)
	away := errors.Is(err, securitylog.ErrAway)
	changed := away != r.away
	r.away = away
	switch {
	case !usable && (wasUsable || changed):
		diagnose(slog.LevelError, "security log archive folder unavailable; rotated files are compressed in the log folder until it works", "archive", r.dir, "error", err)
	case usable && !wasUsable:
		diagnose(slog.LevelInfo, "security log archive folder available again", "archive", r.dir)
	}
}
