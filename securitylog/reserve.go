// Reserve files: disk space that each log sets aside, zero-filled and
// synced so it is really allocated. A write that finds the disk full deletes
// a reserve and writes again, and the archiver makes it again once the disk
// has room after the refill pause.

package securitylog

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

// evictCap is the eviction reserve taken from a reserve budget above 1 MiB.
const evictCap = 1 << 20

// fillStep bounds the zero buffer that MakeReserve writes from.
const fillStep = 1 << 20

// SplitReserve divides budget between the general reserve and the eviction
// reserve, which takes 1 MiB, or half of a budget at or below 1 MiB.
func SplitReserve(budget int64) (general, evict int64) {
	if budget <= 0 {
		return 0, 0
	}
	if budget <= evictCap {
		evict = budget / 2
		return budget - evict, evict
	}
	return budget - evictCap, evictCap
}

// MakeReserve writes size zero bytes to path, synced, through a new
// temporary file renamed into place, so a partial reserve never counts as
// one and nothing is truncated in place. It refuses a negative size before
// it touches the file system. One caller owns path and its temporary
// path+".tmp": another caller using either name can rename or delete its file.
func MakeReserve(path string, size int64) error {
	if size < 0 {
		return fmt.Errorf("reserve %s: negative size %d", path, size)
	}
	temporary := path + ".tmp"
	if err := os.Remove(temporary); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// #nosec G304 -- a temporary in the log's own folder
	file, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = errors.Join(fill(file, size), file.Close())
	if err == nil {
		err = filecheck.Rename(temporary, path)
	}
	if err != nil {
		return errors.Join(err, os.Remove(temporary))
	}
	return filecheck.SyncDir(filepath.Dir(path))
}

// fill writes size zero bytes to file and syncs them.
func fill(file *os.File, size int64) error {
	zeros := make([]byte, min(size, fillStep))
	for at := int64(0); at < size; {
		n, err := file.WriteAt(zeros[:min(int64(len(zeros)), size-at)], at)
		if err != nil {
			return err
		}
		at += int64(n)
	}
	return file.Sync()
}

// RemoveReserve deletes the reserve at path ("" for none) and syncs its
// folder. released, when not nil, holds the release time that the refill
// pause reads: it is set before the unlink and restored when the unlink
// fails. removed reports a deleted reserve. err is the unlink's error, never
// for a missing file, or the folder sync's. The caller that makes the
// reserve owns path (MakeReserve) and released: two removals at once can
// restore each other's release time.
func RemoveReserve(path string, released *atomic.Pointer[time.Time]) (removed bool, err error) {
	if path == "" {
		return false, nil
	}
	var previous *time.Time
	if released != nil {
		// The archiver checks the pause after it sees the file is absent.
		now := time.Now()
		previous = released.Swap(&now)
	}
	if err := os.Remove(path); err != nil {
		if released != nil {
			released.Store(previous)
		}
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, filecheck.SyncDir(filepath.Dir(path))
}
