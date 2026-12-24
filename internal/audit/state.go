// What the archiver last measured, for the metrics, the alerts and the
// limits read, and the reserve file it keeps.

package audit

import (
	"log/slog"
	"os"
	"sync/atomic"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

type diskSpace struct {
	free, total int64
}

// ArchiveState is the archiver's last measurement: the archive folder and
// whether it took the last probe, its bytes and bound and the rotated files
// not yet archived (both from the last listing that succeeded), the free
// bytes of the log's and the archive's disks (-1 unknown, measured each
// pass), the free-space threshold, the reserve bytes in place and the
// evictions made for disk pressure.
type ArchiveState struct {
	Folder                 string
	Usable                 bool
	Bytes, Budget          int64
	Waiting                int64
	FreeLog, FreeArchive   int64
	TotalLog, TotalArchive int64
	MinFree                float64
	Reserve, ReserveSize   int64
	Pressure               int64
}

// ArchivePath is the archive folder, "" without an archiver.
func (a *AuditLog) ArchivePath() string {
	if a.archive == nil {
		return ""
	}
	return a.archive.dir
}

// Archive reports the archiver's state; false without an archiver.
func (a *AuditLog) Archive() (ArchiveState, bool) {
	r := a.archive
	if r == nil {
		return ArchiveState{}, false
	}
	freeLog, totalLog := r.logSpace.Load().reading()
	freeArchive, totalArchive := r.archiveSpace.Load().reading()
	return ArchiveState{Folder: r.dir, Usable: r.usable.Load(), Bytes: r.stored.Load(), Budget: r.budget, Waiting: r.waiting.Load(),
		FreeLog: freeLog, FreeArchive: freeArchive, TotalLog: totalLog, TotalArchive: totalArchive, MinFree: r.minFree, Reserve: r.held.Load(),
		ReserveSize: r.reserve, Pressure: r.pressure.Load()}, true
}

// reading is the disk's free and total bytes; a disk not measured yet reads
// free -1 (unknown) and total 0.
func (d *diskSpace) reading() (free, total int64) {
	if d == nil {
		return -1, 0
	}
	return d.free, d.total
}

// readDisk measures the disk of folder dir; one that cannot be read has free
// and total -1, and the log says why.
func readDisk(dir string) *diskSpace {
	d, err := securitylog.DiskOf(dir)
	if err != nil {
		slog.Error("reading a security log disk; its free space is unknown", "folder", dir, "error", err)
		return &diskSpace{free: -1, total: -1}
	}
	return &diskSpace{free: d.Free, total: d.Total}
}

func (r *archiver) measure() {
	for _, side := range []struct {
		dir   string
		space *atomic.Pointer[diskSpace]
	}{{r.live, &r.logSpace}, {r.dir, &r.archiveSpace}} {
		side.space.Store(readDisk(side.dir))
	}
	if r.dir == "" {
		return
	}
	same, err := sameFolder(r.dir, r.live)
	if err != nil || same {
		return
	}
	files, err := RotatedFiles(r.log.path, "")
	if err != nil {
		slog.Error("listing live security log files; the backlog keeps its last reading", "error", err)
		return
	}
	r.waiting.Store(int64(len(files)))
}

func (r *archiver) measureArchive() error {
	files, err := securitylog.Scan(r.dir, r.log.path)
	if err != nil {
		return err
	}
	var stored int64
	for _, f := range files {
		stored += f.Bytes
	}
	r.stored.Store(stored)
	return nil
}

// keepReserve makes each reserve file when it is missing and the disk has
// room for it above the free-space threshold, reporting the sum of both in
// r.held.
func (r *archiver) keepReserve() {
	var held int64
	for _, item := range []struct {
		path     string
		size     int64
		released *atomic.Pointer[time.Time]
	}{
		{r.log.reservePath, r.generalReserve, &r.released},
		{r.log.evictReservePath, r.evictReserve, &r.evictReleased},
	} {
		if item.path == "" || item.size <= 0 {
			continue
		}
		present, due := refillDue(item.path, item.released, r.pause)
		if present {
			held += item.size
		}
		if !due {
			continue
		}
		d, err := securitylog.DiskOf(r.live)
		if err != nil || (d.Total > 0 && (d.Below(r.minFree, 2*r.reserve) || d.Free-item.size < int64(r.minFree*float64(d.Total)))) {
			continue
		}
		if err := filecheck.Reserve(r.ctx, item.path, item.size); err != nil {
			if r.ctx.Err() != nil {
				return
			}
			slog.Error("making the audit reserve; retried at the next pass", "path", item.path, "error", err)
			continue
		}
		held += item.size
	}
	r.held.Store(held)
}

// sameFolder reports whether a and b name one folder, also through a link, a junction or another spelling. An identity it cannot read is an error, never a different folder: the archiver would copy a file onto itself and delete the copy.
func sameFolder(a, b string) (bool, error) {
	// Links resolve first: a path such as live/link/.. names the link target's parent, not live.
	a, err := resolveFolder(a)
	if err != nil {
		return false, err
	}
	b, err = resolveFolder(b)
	if err != nil {
		return false, err
	}
	if a == b {
		return true, nil
	}
	ia, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	ib, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	return os.SameFile(ia, ib), nil
}
