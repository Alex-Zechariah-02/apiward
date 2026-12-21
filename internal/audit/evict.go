// Eviction under FullEvict: the oldest files are deleted, each only after a
// synced audit.evicted record naming it, its size, SHA-256 and the times of
// its first and last records, so no deletion is ever without its record.
// The archive is kept within its bound, the active folder within
// maxFiles × maxBytes, and each disk above its free-space threshold (the
// kubelet's disk-pressure eviction, Elasticsearch's watermarks). A file
// evicted while an older one remains leaves a tombstone, so readers report
// it as evicted rather than missing.

package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// Reasons an audit.evicted record gives.
const (
	evictArchive  = "archive_budget"
	evictLog      = "log_budget"
	evictPressure = "disk_pressure"
)

// trim evicts until every bound holds or nothing is left to evict.
func (r *archiver) trim() {
	files, err := RotatedFiles(r.log.path, r.dir)
	if err != nil {
		slog.Error("listing security log files for eviction", "error", err)
		return
	}
	left, err := securitylog.Trim(r.ctx, files, securitylog.Pass{
		Rules: []securitylog.Rule{
			{Reason: evictArchive, Pick: func(c []securitylog.File, kept func(bool) int64) securitylog.Choice {
				return r.overArchive(c, r.spaceSeen, kept(true))
			}},
			{Reason: evictLog, Pick: func(c []securitylog.File, kept func(bool) int64) securitylog.Choice {
				return r.overLive(c, r.spaceSeen, kept(false))
			}},
			{Reason: evictPressure, Pick: func(c []securitylog.File, _ func(bool) int64) securitylog.Choice {
				return r.underPressure(c, r.spaceSeen)
			}},
		},
		Evict: func(files []securitylog.File, at int, reason string, seen uint64) error {
			if err := r.evict(files, at, reason); err != nil {
				return err
			}
			r.spaceSeen = seen
			return nil
		},
		Report: reportEviction,
	})
	if err != nil {
		return
	}
	r.sweep(left)
}

// reportEviction logs a file the pass could not evict: an unreadable one
// stays, any other failure ends the pass; both are retried at the next pass.
func reportEviction(f securitylog.File, err error) {
	if errors.Is(err, securitylog.ErrUnreadable) {
		slog.Error("a security log file cannot be described; it stays and is retried at the next pass", "file", f.Name, "error", err)
		return
	}
	slog.Error("evicting a security log file; retried at the next pass", "file", f.Name, "error", err)
}

// overArchive picks the oldest archived file while the archive exceeds its
// bound, or -1.
// kept is the bytes of the archived files that this pass keeps, which count
// against the bound but are never picked.
func (r *archiver) overArchive(files []securitylog.File, seen uint64, kept int64) securitylog.Choice {
	if r.budget <= 0 {
		return securitylog.Choice{At: -1, Seen: seen}
	}
	return securitylog.Choice{At: securitylog.OldestOver(files, true, r.budget-kept), Seen: seen}
}

// overLive picks the oldest rotated file in the active folder while the
// folder, the active file included, exceeds its bound, or -1.
// kept is the bytes of the live folder's files that this pass keeps, which
// count against the bound but are never picked.
func (r *archiver) overLive(files []securitylog.File, seen uint64, kept int64) securitylog.Choice {
	return securitylog.Choice{At: securitylog.OldestOver(files, false, r.log.budget()-r.log.snapshot().active-kept), Seen: seen}
}

// underPressure picks the oldest file on a disk below its free-space
// threshold, or -1. While a reserve is released a disk must also have twice
// the reserve free. Each write refused for want of space also picks one file
// on the log disk, whatever its free space reads (a quota or inode limit).
func (r *archiver) underPressure(files []securitylog.File, seen uint64) securitylog.Choice {
	fails := r.log.spaceFails.Load()
	// Failures the log recovered from need no eviction.
	seen = max(seen, r.log.spaceSettled.Load())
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
		same, err := sameFolder(root.dir, r.live)
		full := err == nil && same && (state == healthNoSpace || state == healthDown) && fails != seen
		if root.err != nil || !full && !root.space.Below(r.minFree, floor) {
			continue
		}
		for i, f := range files {
			if shared || f.Archived != root.live {
				if full {
					return securitylog.Choice{At: i, Seen: seen + 1}
				}
				return securitylog.Choice{At: i, Seen: seen}
			}
		}
	}
	return securitylog.Choice{At: -1, Seen: seen}
}

// evict records files[at] and deletes it; a file newer than another still
// present leaves a tombstone first.
func (r *archiver) evict(files []securitylog.File, at int, reason string) error {
	f := files[at]
	e, err := describeStored(f)
	if err != nil {
		return fmt.Errorf("%w: %w", securitylog.ErrUnreadable, err)
	}
	digest, err := fileDigest(f.Path())
	if err != nil {
		return fmt.Errorf("%w: %w", securitylog.ErrUnreadable, err)
	}
	where := placeLive
	if f.Archived {
		where = placeArchive
	}
	e.Kind, e.File, e.Bytes, e.Digest, e.Reason, e.Target, e.Archived = KindEvicted, f.Plain(), f.Bytes, digest, reason, where, 0
	if err := r.recordEviction(e); err != nil {
		return err
	}
	if at > 0 {
		if err := tombstone(r.live, f.Plain()); err != nil {
			return err
		}
	}
	if err := os.Remove(f.Path()); err != nil {
		return err
	}
	if f.Archived {
		r.stored.Add(-f.Bytes)
	} else {
		r.log.liveChanged()
	}
	if err := filecheck.SyncDir(f.Dir); err != nil {
		return err
	}
	r.log.evictions.Add(1)
	if reason == evictPressure {
		r.pressure.Add(1)
	}
	return nil
}

// recordEviction writes an audit.evicted record through commitEviction so it
// can use the eviction reserve while the log refuses other writes for noSpace.
func (r *archiver) recordEviction(e Event) error {
	ctx, cancel := context.WithTimeout(context.Background(), recordWait)
	defer cancel()
	return r.log.commitEviction(ctx, e)
}

// describeStored describes a file: from its gzip header when compressed,
// else by reading it.
func describeStored(f securitylog.File) (Event, error) {
	if !f.Packed {
		return describe(f.Path(), "")
	}
	p, err := ReadPacked(f.Path())
	if err != nil {
		return Event{}, err
	}
	return Event{File: f.Plain(), Bytes: p.Bytes, Digest: p.Digest, First: p.First, Last: p.Last}, nil
}

// fileDigest is the SHA-256 of the file as stored.
func fileDigest(path string) (digest string, err error) {
	file, err := OpenShared(path)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// tombstone writes the empty, synced file <name>.evicted in dir.
func tombstone(dir, name string) error {
	// 0600: the tombstone is the gateway's own file.
	// #nosec G304 -- a tombstone in the configured audit folder
	file, err := os.OpenFile(filepath.Join(dir, name+evictedSuffix), os.O_CREATE|os.O_WRONLY, fileMode)
	if err != nil {
		return err
	}
	return errors.Join(file.Close(), filecheck.SyncDir(dir))
}

// sweep removes tombstones no reader needs: those of files present again and
// those older than the oldest file present, whose gap is never checked.
func (r *archiver) sweep(files []securitylog.File) {
	names, err := Tombstones(r.log.path)
	if err != nil {
		slog.Error("listing security log tombstones; swept at the next pass", "error", err)
		return
	}
	if len(names) == 0 {
		return
	}
	for name := range names {
		gone, ok := securitylog.Parse(name, r.log.path)
		present := slices.ContainsFunc(files, func(f securitylog.File) bool { return f.Plain() == name })
		if ok && !present && len(files) > 0 && securitylog.LowFirst.Compare(gone, files[0]) > 0 {
			continue
		}
		if err := os.Remove(filepath.Join(r.live, name+evictedSuffix)); err != nil {
			slog.Error("removing a security log tombstone", "name", name, "error", err)
		}
	}
}
