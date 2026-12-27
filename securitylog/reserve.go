// Reserve files: disk space that each log sets aside, zero-filled and
// synced so it is really allocated. A write that finds the disk full deletes
// a reserve and writes again, and the archiver makes it again once the disk
// has room after the refill pause.

package securitylog

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

// evictCap is the most that the eviction reserve takes from a reserve budget.
const evictCap = 1 << 20

// SplitReserve divides budget between the general reserve and the eviction
// reserve, which takes half of it, at most 1 MiB.
func SplitReserve(budget int64) (general, evict int64) {
	if budget <= 0 {
		return 0, 0
	}
	evict = min(budget/2, evictCap)
	return budget - evict, evict
}

// MakeReserve writes size zero bytes to path, synced, through a new
// temporary file renamed into place, so a partial reserve never counts as
// one and nothing is truncated in place. When ctx ends first it removes the
// temporary file, leaves no reserve and returns the error of ctx. It refuses a negative size before
// it touches the file system. One caller owns path and its temporary
// path+".tmp": another caller using either name can rename or delete its file.
func MakeReserve(ctx context.Context, path string, size int64) error {
	return filecheck.Reserve(ctx, path, size)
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
