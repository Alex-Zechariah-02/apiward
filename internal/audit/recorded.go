// A rotated file whose copy has its synced record and that could not be deleted
// yet, as one that another program holds open on Windows. The archiver retries
// only the deletion: a copy and a receipt at each pass would use up the room
// that a full log keeps for receipts. Kept in memory: after a restart the file
// gets one more receipt.

package audit

import (
	"os"
	"path/filepath"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

type recorded struct {
	name     string // in the log folder
	copy     string
	bytes    int64 // of the copy
	archived bool  // whether the copy is in the archive folder or the log folder
	size     int64 // of the file itself
	changed  time.Time
}

// of reports whether f is still the recorded file, not one that somebody put
// at its name since.
func (p recorded) of(f securitylog.File) bool {
	if p.name != f.Name {
		return false
	}
	info, err := os.Lstat(f.Path())
	if err != nil {
		return false
	}
	return info.Size() == p.size && info.ModTime().Equal(p.changed)
}

// copyName is the name of the copy that the archiver makes of f.
func (r *archiver) copyName(f securitylog.File) string {
	if f.Packed || r.plain {
		return f.Name
	}
	return f.Name + securitylog.PackedSuffix
}

// copied reports whether the recorded copy is still where its receipt says. One
// that cannot be seen, as on a disk that went, counts as gone, and the file is
// copied again.
func (r *archiver) copied() bool {
	if !r.recorded.archived {
		info, err := os.Lstat(filepath.Join(r.live, r.recorded.copy))
		if err != nil {
			return false
		}
		return r.recorded.is(info)
	}
	root, err := r.own.Open()
	if err != nil {
		return false
	}
	info, err := root.Lstat(r.recorded.copy)
	closed := root.Close()
	if err != nil {
		return false
	}
	return closed == nil && r.recorded.is(info)
}

func (p recorded) is(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Size() == p.bytes
}

// release deletes the recorded file f from the log folder.
func (r *archiver) release(f securitylog.File) error {
	if err := r.remove(f); err != nil {
		return err
	}
	r.recorded = recorded{}
	r.log.liveChanged()
	return securitylog.SyncDir(r.live)
}

// remove deletes a rotated file once no Snapshot needs it to stay.
func (r *archiver) remove(f securitylog.File) error {
	r.log.removal.Lock()
	defer r.log.removal.Unlock()
	return os.Remove(f.Path())
}
