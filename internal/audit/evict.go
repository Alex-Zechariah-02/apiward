// Eviction under FullEvict: the oldest files are deleted, each only after a
// synced audit.evicted record naming it, its size, SHA-256 and the times of
// its first and last records, so no deletion is ever without its record.
// The archive is kept within its bound, the active folder within
// maxFiles × maxBytes, and each disk above its free-space threshold (the
// kubelet's disk-pressure eviction, Elasticsearch's watermarks). A file
// evicted while an older one remains, or may remain in an archive folder that
// is away (hidden.go), leaves a tombstone, so readers report it as evicted
// rather than missing.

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
	found, err := r.files(ListFiles)
	if err != nil {
		slog.Error("listing security log files for eviction", "error", err)
		return
	}
	files, evict := found.Files, r.evict
	if r.hidden(files) {
		evict = r.evictHidden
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
		Evict:  evict,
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
	if errors.Is(err, errSettled) {
		slog.Info("the security log recovered; no file is evicted for its last failure", "file", f.Name)
		return
	}
	if errors.Is(err, context.Canceled) {
		return // a stop ended the pass
	}
	slog.Error("evicting a security log file; retried at the next pass", "file", f.Name, "error", err)
}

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
// the reserve free. Each write refused for want of space also picks one file
// on the log disk, whatever its free space reads (a quota or inode limit).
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

// evict records picked.File and deletes it; a file newer than another still
// present leaves a tombstone first. The eviction counts once the file is
// gone, also when the folder sync then fails.
func (r *archiver) evict(picked securitylog.Eviction) error {
	f := picked.File
	e, err := describeStored(r.ctx, f)
	if r.ctx.Err() != nil {
		return r.ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("%w: %w", securitylog.ErrUnreadable, err)
	}
	digest, err := fileDigest(r.ctx, f.Path())
	if r.ctx.Err() != nil {
		return r.ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("%w: %w", securitylog.ErrUnreadable, err)
	}
	where := placeLive
	if f.Archived {
		// The disk can go after the listing. Checked before the record, which
		// must not announce a deletion that does not follow.
		if err := r.own.Check(); err != nil {
			return err
		}
		where = placeArchive
	}
	e.Kind, e.File, e.Bytes, e.Digest, e.Reason, e.Target, e.Archived = KindEvicted, f.Plain(), f.Bytes, digest, picked.Reason, where, 0
	// Only a pick that answers a refused write raises the count.
	answers := uint64(0)
	if picked.Seen > r.spaceSeen {
		answers = picked.Seen
	}
	if err := r.recordEviction(e, answers); err != nil {
		return err
	}
	if picked.Older {
		if err := tombstone(r.live, f.Plain()); err != nil {
			return err
		}
	}
	if err := r.discard(f); err != nil {
		return err
	}
	r.spaceSeen = picked.Seen
	r.log.evictions.Add(1)
	if picked.Reason == evictPressure {
		r.pressure.Add(1)
	}
	if f.Archived {
		r.stored.Add(-f.Bytes)
	} else {
		r.log.liveChanged()
	}
	return securitylog.SyncDir(f.Dir)
}

// discard deletes an evicted file as remove does and notes its name for the
// readers that listed it.
func (r *archiver) discard(f securitylog.File) error {
	r.log.removal.Lock()
	defer r.log.removal.Unlock()
	if err := os.Remove(f.Path()); err != nil {
		return err
	}
	last, known := securitylog.Parse(r.log.newest, r.log.path)
	if !known || securitylog.LowFirst.Compare(f, last) > 0 {
		r.log.newest = f.Plain()
	}
	return nil
}

// recordEviction writes an audit.evicted record through commitEviction so it
// can use the eviction reserve while the log refuses other writes for noSpace.
func (r *archiver) recordEviction(e Event, answers uint64) error {
	ctx, cancel := context.WithTimeout(context.Background(), recordWait)
	defer cancel()
	return r.log.commitEviction(ctx, e, answers)
}

// describeStored describes a file: from its gzip header when compressed,
// else by reading it.
func describeStored(ctx context.Context, f securitylog.File) (Event, error) {
	if !f.Packed {
		return describe(ctx, f.Path(), "")
	}
	p, err := ReadPacked(f.Path())
	if err != nil {
		return Event{}, err
	}
	return Event{File: f.Plain(), Bytes: p.Bytes, Digest: p.Digest, First: p.First, Last: p.Last}, nil
}

// fileDigest is the SHA-256 of the file as stored.
func fileDigest(ctx context.Context, path string) (digest string, err error) {
	file, err := OpenShared(path)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	sum := sha256.New()
	if _, err := io.Copy(sum, stoppable{ctx, file}); err != nil {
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
	return errors.Join(file.Close(), securitylog.SyncDir(dir))
}

// sweep removes tombstones no reader needs: those of files present again and
// those older than the oldest file present, whose gap is never checked. While
// the archive may hide older files, those stay.
func (r *archiver) sweep(files []securitylog.File) {
	names, err := Tombstones(r.log.path)
	if err != nil {
		slog.Error("listing security log tombstones; swept at the next pass", "error", err)
		return
	}
	if len(names) == 0 {
		return
	}
	hidden := r.hidden(files)
	for name := range names {
		gone, ok := securitylog.Parse(name, r.log.path)
		present := slices.ContainsFunc(files, func(f securitylog.File) bool { return f.Plain() == name })
		if ok && !present && (hidden || len(files) > 0 && securitylog.LowFirst.Compare(gone, files[0]) > 0) {
			continue
		}
		r.forget(name)
	}
}
