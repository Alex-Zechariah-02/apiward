// The reserve file: space set aside on the active file's disk, zero-filled
// and synced so it is really allocated (a ballast file). When a write finds
// no space, the writer deletes it and writes again, so records are still
// saved while the archiver evicts the oldest files; the archiver makes it
// again once the disk has room.

package audit

import (
	"log/slog"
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
	removed, err := securitylog.RemoveReserve(path, released)
	if err != nil && !removed {
		slog.Error("releasing the "+name, "error", err)
		return false
	}
	if err != nil {
		slog.Error("syncing the folder after releasing the "+name, "error", err)
	}
	if removed {
		slog.Warn(warning, "reserve", path)
	}
	return removed
}
