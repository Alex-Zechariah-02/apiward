// Recovery records that contradict the log. Such a conflict proves nothing: what it can
// hide is neither found nor absent, and the log keeps the bytes as they are. A log whose
// active file is in a conflict goes on in a new file, because a reader could leave out
// whatever follows in the old one.

package audit

import (
	"cmp"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
)

// where is the file that c puts in doubt, or the one with the record that names none.
func (c Conflict) where() string { return cmp.Or(c.doubt, c.holder) }

// reach is the place in the list of the newest file that c can hide records of, or -1
// when no file of the list is in c.
func (h *history) reach(c Conflict) int { return max(h.place(c.doubt), h.place(c.holder)) }

// contested reports whether the startup section in the first end bytes of active, the
// file at path, puts that file in a conflict. Older versions could name there the file
// itself, which takes all that follows out of the log, a clean stop included.
func contested(active io.ReaderAt, path string, end int64) (bool, error) {
	name, known := filepath.Base(path), NewExclusions(path)
	if _, err := known.Startup(io.NewSectionReader(active, 0, end), name); err != nil {
		return false, err
	}
	return slices.ContainsFunc(known.conflicts, func(c Conflict) bool { return c.doubt == name || c.holder == name }), nil
}

// seal sets a contested active file aside, unchanged, before the first record of this run,
// and opens a new one. A file that cannot be set aside is replaced, now or at a later try.
func (a *AuditLog) seal() error {
	if !a.opening.contested {
		return nil
	}
	err := a.reopen()
	if err == nil {
		diagnose(slog.LevelWarn, "audit file set aside: its recovery records contradict it", "file", a.marker)
		return nil
	}
	if errors.Is(err, errIdentity) {
		a.distrust(reasonRotation) // else the log would go on in this file once its lock is back
	}
	if lost := a.cut(err); lost != nil {
		return lost
	}
	return a.failWrite(err, reasonRotation)
}
