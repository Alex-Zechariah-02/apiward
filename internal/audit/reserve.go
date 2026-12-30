// The reserve file: space set aside on the active file's disk, zero-filled
// and synced so it is really allocated (a ballast file). When a batch finds no
// space at its exact size either, the writer deletes the reserve and writes
// again, so records are still saved while the archiver evicts the oldest
// files; the archiver makes it again once the disk has room.

package audit

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"sync/atomic"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func reserveName(active string) string {
	return active + reserveSuffix
}

func evictReserveName(active string) string {
	return active + ".evict" + reserveSuffix
}

// releaseEvictReserve deletes the eviction reserve file and syncs its folder
// so commitEviction can write an audit.evicted record while in noSpace.
func (a *AuditLog) releaseEvictReserve() bool {
	if err := a.checkOwner(); err != nil {
		return false
	}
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
	if err := a.checkOwner(); err != nil {
		return false
	}
	var released *atomic.Pointer[time.Time]
	if a.archive != nil {
		released = &a.archive.released
	}
	if !removeReserve(a.reservePath, "audit reserve", "audit reserve released: the disk is full", released) {
		return false
	}
	a.archive.signal()
	return true
}

// refillDue reports whether the reserve at path is held and, when it is not,
// whether the pause since its release is over. One it cannot check is neither.
func refillDue(path string, released *atomic.Pointer[time.Time], pause time.Duration) (held, due bool) {
	if _, err := os.Stat(path); err == nil {
		return true, false
	} else if !errors.Is(err, fs.ErrNotExist) {
		diagnose(slog.LevelError, "checking the audit reserve", "path", path, "error", err)
		return false, false
	}
	// Read after the stat: removeReserve sets the time before the file goes.
	at := released.Load()
	return false, at == nil || time.Since(*at) >= pause
}

// removeReserve deletes the reserve at path, syncs its folder and logs
// warning, reporting whether a reserve was deleted.
func removeReserve(path, name, warning string, released *atomic.Pointer[time.Time]) bool {
	removed, err := securitylog.RemoveReserve(path, released)
	if err != nil && !removed {
		diagnose(slog.LevelError, "releasing the "+name, "error", err)
		return false
	}
	if err != nil {
		diagnose(slog.LevelError, "syncing the folder after releasing the "+name, "error", err)
	}
	if removed {
		diagnose(slog.LevelWarn, warning, "reserve", path)
	}
	return removed && err == nil
}
