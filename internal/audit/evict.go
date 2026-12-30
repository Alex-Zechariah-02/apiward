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
	"errors"
	"fmt"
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

func (r *archiver) trim() { r.trimListed(nil) }

func (r *archiver) trimListed(cached *Listing) {
	if r.ctx.Err() != nil || r.log.checkOwner() != nil {
		return
	}
	found := Listing{}
	if cached != nil {
		found = *cached
	} else {
		var err error
		if found, err = r.files(func(active string, archive folder) (Listing, error) {
			return listWholeContext(r.ctx, active, archive)
		}); err != nil {
			if r.ctx.Err() == nil {
				diagnose(slog.LevelError, "listing security log files for eviction", "error", err)
			}
			return
		}
	}
	if r.ctx.Err() != nil {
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
		Report: r.reportEviction,
	})
	if err != nil || r.ctx.Err() != nil {
		return
	}
	r.sweep(left)
}

// reportEviction logs a file the pass could not evict: one that cannot be read or
// deleted stays, any other failure ends the pass; both are retried at the next pass.
func (r *archiver) reportEviction(f securitylog.File, err error) {
	if errors.Is(err, securitylog.ErrUnreadable) {
		diagnose(slog.LevelError, "a security log file cannot be read or deleted, so it is not evicted; retried at the next pass", "file", f.Name, "error", err)
		return
	}
	if errors.Is(err, securitylog.ErrAway) {
		r.note(err) // says it once; the next pass finds the archive away too
		return
	}
	if errors.Is(err, errSettled) {
		diagnose(slog.LevelInfo, "the security log recovered; no file is evicted for its last failure", "file", f.Name)
		return
	}
	if errors.Is(err, context.Canceled) {
		return // a stop ended the pass
	}
	diagnose(slog.LevelError, "evicting a security log file; retried at the next pass", "file", f.Name, "error", err)
}

// evict records picked.File and deletes it; a file newer than another still
// present leaves a tombstone first. Its folder stays open from description to
// deletion so a different disk at the archive path is never touched.
func (r *archiver) evict(picked securitylog.Eviction) (err error) {
	f := picked.File
	root, err := r.folder(f)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	if err := deletable(f); err != nil {
		return fmt.Errorf("%w: %w", securitylog.ErrUnreadable, err)
	}
	seen, err := root.Lstat(f.Name)
	if err != nil {
		return fmt.Errorf("%w: %w", securitylog.ErrUnreadable, err)
	}
	e, digest, err := describeEvicted(r.ctx, root, f)
	if r.ctx.Err() != nil {
		return r.ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("%w: %w", securitylog.ErrUnreadable, err)
	}
	where := placeLive
	if f.Archived {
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
	if err := r.log.checkOwner(); err != nil {
		return err
	}
	if picked.Older {
		if err := tombstone(r.live, f.Plain()); err != nil {
			return err
		}
	}
	if err := r.discard(root, f, seen); err != nil {
		return err
	}
	fails := r.log.spaceFails.Load()
	r.spaceSeen = picked.Seen
	if answers != 0 {
		r.spaceSeen = max(r.spaceSeen, fails)
	}
	r.log.evictions.Add(1)
	if picked.Reason == evictPressure {
		r.pressure.Add(1)
	}
	if f.Archived {
		r.stored.Add(-f.Bytes)
	} else {
		r.log.liveChanged()
	}
	return securitylog.SyncRoot(root)
}

// folder opens the folder of f: the log's own archive, or the log folder.
func (r *archiver) folder(f securitylog.File) (*os.Root, error) {
	if f.Archived {
		return r.own.Open()
	}
	return os.OpenRoot(f.Dir)
}

// discard deletes an evicted file in root, its folder, as remove does and notes its name for the
// readers that listed it. Another file than seen, which the record names, stays.
func (r *archiver) discard(root *os.Root, f securitylog.File, seen os.FileInfo) error {
	r.log.removal.Lock()
	defer r.log.removal.Unlock()
	if err := r.log.checkOwner(); err != nil {
		return err
	}
	now, err := root.Lstat(f.Name)
	if err != nil {
		return err
	}
	if err := securitylog.Unchanged(seen, now); err != nil {
		return fmt.Errorf("%w: %w", securitylog.ErrUnreadable, err)
	}
	if err := root.Remove(f.Name); err != nil {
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
	if r.log.checkOwner() != nil {
		return
	}
	names, err := Tombstones(r.log.path)
	if err != nil {
		diagnose(slog.LevelError, "listing security log tombstones; swept at the next pass", "error", err)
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
