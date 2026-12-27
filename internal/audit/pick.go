// Which file an eviction takes: the oldest one of a folder over its bound, or on a
// disk below its free-space threshold. evict.go deletes what is picked.

package audit

import "github.com/Alex-Zechariah-02/apiward/securitylog"

// overArchive picks the oldest archived file while the archive exceeds its
// bound, or nothing.
// kept is the bytes of the archived files that this pass keeps, which count
// against the bound but are never picked.
func (r *archiver) overArchive(files []securitylog.File, seen uint64, kept int64) securitylog.Choice {
	if r.budget <= 0 {
		return securitylog.Choice{}
	}
	return securitylog.Take(securitylog.OldestOver(files, true, r.budget-kept), seen)
}

// overLive picks the oldest rotated file in the active folder while the
// folder, the active file included, exceeds its bound, or nothing.
// kept is the bytes of the live folder's files that this pass keeps, which
// count against the bound but are never picked.
func (r *archiver) overLive(files []securitylog.File, seen uint64, kept int64) securitylog.Choice {
	return securitylog.Take(securitylog.OldestOver(files, false, r.log.budget()-r.log.snapshot().active-kept), seen)
}

// underPressure picks the oldest file on a disk below its free-space
// threshold, or nothing. While a reserve is released a disk must also have twice
// the reserve free. Writes refused for want of space before a deletion ends
// share one eviction on the log disk.
func (r *archiver) underPressure(files []securitylog.File, seen uint64) securitylog.Choice {
	fails := r.log.spaceFails.Load()
	// Failures the log recovered from need no eviction.
	answered := max(seen, r.log.spaceSettled.Load())
	floor := int64(0)
	if r.reserve > 0 && r.held.Load() < r.reserve {
		floor = 2 * r.reserve
	}
	liveDisk, liveErr := securitylog.DiskOf(r.live)
	archiveDisk, archiveErr := securitylog.DiskOf(r.dir)
	shared := liveErr == nil && archiveErr == nil && liveDisk.ID == archiveDisk.ID
	for _, root := range []struct {
		dir   string
		space securitylog.Space
		err   error
		live  bool
	}{
		{r.live, liveDisk, liveErr, true},
		{r.dir, archiveDisk, archiveErr, false},
	} {
		state := r.log.currentHealth()
		same, err := securitylog.SameFolder(root.dir, r.live)
		full := err == nil && same && (state == healthNoSpace || state == healthDown) && fails > answered
		if root.err != nil || !full && !root.space.Below(r.minFree, floor) {
			continue
		}
		for i, f := range files {
			if shared || f.Archived != root.live {
				if full {
					return securitylog.Take(i, answered+1)
				}
				return securitylog.Take(i, seen)
			}
		}
	}
	return securitylog.Choice{}
}
