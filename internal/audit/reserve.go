// The reserve file: space set aside on the active file's disk, zero-filled
// and synced so it is really allocated (a ballast file). When a write finds
// no space, the writer deletes it and writes again, so records are still
// saved while the archiver evicts the oldest files; the archiver makes it
// again once the disk has room.

package audit

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

func reserveName(active string) string {
	return active + reserveSuffix
}

func evictReserveName(active string) string {
	return active + ".evict" + reserveSuffix
}

// evictReserveCap is the dedicated eviction headroom taken out of the reserve
// budget; at or below 1 MiB the budget is split evenly between both files.
const evictReserveCap = 1 << 20

func reserveSplit(budget int64) (general, evict int64) {
	if budget <= 0 {
		return 0, 0
	}
	if budget <= evictReserveCap {
		evict = budget / 2
		return budget - evict, evict
	}
	return budget - evictReserveCap, evictReserveCap
}

// releaseEvictReserve deletes the eviction reserve file and syncs its folder
// so commitEviction can write an audit.evicted record while in noSpace.
func (a *AuditLog) releaseEvictReserve() bool {
	var released *atomic.Pointer[time.Time]
	if a.archive != nil {
		released = &a.archive.evictReleased
	}
	return removeReserve(a.evictReservePath, "eviction reserve", "audit eviction reserve released to record an eviction while the disk is full", released)
}

// releaseReserve deletes the reserve file so a write that met no space can
// be tried again, and reports whether one was deleted. Only the writer
// calls it.
func (a *AuditLog) releaseReserve() bool {
	var released *atomic.Pointer[time.Time]
	if a.archive != nil {
		released = &a.archive.released
	}
	if !removeReserve(a.reservePath, "audit reserve", "audit reserve released: the disk is full; the oldest security log files are evicted to make room", released) {
		return false
	}
	a.archive.signal()
	return true
}

// removeReserve deletes the reserve at path, syncs its folder and logs
// warning, reporting whether a reserve was deleted.
func removeReserve(path, name, warning string, released *atomic.Pointer[time.Time]) bool {
	if path == "" {
		return false
	}
	var previous *time.Time
	if released != nil {
		// The keeper checks the pause after observing the file is absent.
		now := time.Now()
		previous = released.Swap(&now)
	}
	if err := os.Remove(path); err != nil {
		if released != nil {
			released.Store(previous)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			slog.Error("releasing the "+name, "error", err)
		}
		return false
	}
	if err := filecheck.SyncDir(filepath.Dir(path)); err != nil {
		slog.Error("syncing the folder after releasing the "+name, "error", err)
	}
	slog.Warn(warning, "reserve", path)
	return true
}

// makeReserve writes the reserve file at path: size zero bytes, synced,
// then renamed into place, so a partial reserve never counts as one.
func makeReserve(path string, size int64) error {
	temporary := path + ".tmp"
	if err := os.Remove(temporary); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// 0600: the reserve is the gateway's own file.
	// #nosec G304 -- a temporary in the configured audit folder
	file, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return err
	}
	err = fillZeros(file, size)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = filecheck.Rename(temporary, path)
	}
	if err != nil {
		return errors.Join(err, os.Remove(temporary))
	}
	return filecheck.SyncDir(filepath.Dir(path))
}

// fillZeros writes size zero bytes to file and syncs them.
func fillZeros(file *os.File, size int64) error {
	for at := int64(0); at < size; {
		n, err := file.WriteAt(zeros[:min(int64(len(zeros)), size-at)], at)
		if err != nil {
			return err
		}
		at += int64(n)
	}
	return file.Sync()
}
