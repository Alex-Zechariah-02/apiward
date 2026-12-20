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
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"github.com/Alex-Zechariah-02/apiward/internal/disk"
	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

// Reasons an audit.evicted record gives.
const (
	evictArchive  = "archive_budget"
	evictLog      = "log_budget"
	evictPressure = "disk_pressure"
)

type eviction struct {
	at   int
	seen uint64
}

type unreadable struct{ err error }

func (u unreadable) Error() string { return "cannot be described: " + u.err.Error() }

func (u unreadable) Unwrap() error { return u.err }

// trim evicts until every bound holds or nothing is left to evict.
func (r *archiver) trim() {
	files, err := RotatedFiles(r.log.path, r.dir)
	if err != nil {
		slog.Error("listing security log files for eviction", "error", err)
		return
	}
	kept := map[string]bool{}
	for _, rule := range []struct {
		reason string
		pick   func([]RotatedFile, uint64) eviction
	}{
		{evictArchive, func(c []RotatedFile, seen uint64) eviction {
			return r.overArchive(c, seen, keptBytes(files, kept, true))
		}},
		{evictLog, func(c []RotatedFile, seen uint64) eviction {
			return r.overLive(c, seen, keptBytes(files, kept, false))
		}},
		{evictPressure, r.underPressure},
	} {
		for len(files) > 0 && r.ctx.Err() == nil {
			candidates := slices.DeleteFunc(slices.Clone(files), func(f RotatedFile) bool { return kept[f.Path()] })
			picked := rule.pick(candidates, r.spaceSeen)
			at := picked.at
			if at < 0 {
				break
			}
			index := slices.IndexFunc(files, func(f RotatedFile) bool { return f.Path() == candidates[at].Path() })
			if err := r.evict(files, index, rule.reason); err != nil {
				if _, ok := errors.AsType[unreadable](err); ok {
					slog.Error("a security log file cannot be described; it stays and is retried at the next pass", "file", files[index].Name, "error", err)
					kept[files[index].Path()] = true
					continue
				}
				slog.Error("evicting a security log file; retried at the next pass", "file", files[index].Name, "error", err)
				return
			}
			r.spaceSeen = picked.seen
			files = slices.Delete(files, index, index+1)
		}
	}
	r.sweep(files)
}

// overArchive picks the oldest archived file while the archive exceeds its
// bound, or -1.
// kept is the bytes of the archived files that this pass keeps, which count
// against the bound but are never picked.
func (r *archiver) overArchive(files []RotatedFile, seen uint64, kept int64) eviction {
	if r.budget <= 0 {
		return eviction{at: -1, seen: seen}
	}
	return eviction{at: oldestOver(files, true, r.budget-kept), seen: seen}
}

// overLive picks the oldest rotated file in the active folder while the
// folder, the active file included, exceeds its bound, or -1.
// kept is the bytes of the live folder's files that this pass keeps, which
// count against the bound but are never picked.
func (r *archiver) overLive(files []RotatedFile, seen uint64, kept int64) eviction {
	return eviction{at: oldestOver(files, false, r.log.budget()-r.log.snapshot().active-kept), seen: seen}
}

// keptBytes is the size of the files of one folder that this pass keeps.
func keptBytes(files []RotatedFile, kept map[string]bool, archived bool) int64 {
	var sum int64
	for _, f := range files {
		if kept[f.Path()] && f.Archived == archived {
			sum += f.Bytes
		}
	}
	return sum
}

// oldestOver picks the oldest file of one folder (the archive when archived,
// else the live folder) while that folder's files hold more than bound bytes, or -1.
func oldestOver(files []RotatedFile, archived bool, bound int64) int {
	var held int64
	first := -1
	for i, f := range files {
		if f.Archived != archived {
			continue
		}
		held += f.Bytes
		if first < 0 {
			first = i
		}
	}
	if first < 0 || held <= bound {
		return -1
	}
	return first
}

// underPressure picks the oldest file on a disk below its free-space
// threshold, or -1. While a reserve is released a disk must also have twice
// the reserve free. Each write refused for want of space also picks one file
// on the log disk, whatever its free space reads (a quota or inode limit).
func (r *archiver) underPressure(files []RotatedFile, seen uint64) eviction {
	fails := r.log.spaceFails.Load()
	// Failures the log recovered from need no eviction.
	seen = max(seen, r.log.spaceSettled.Load())
	floor := int64(0)
	if r.reserve > 0 && r.held.Load() < r.reserve {
		floor = 2 * r.reserve
	}
	liveDisk, liveErr := disk.Of(r.live)
	archiveDisk, archiveErr := disk.Of(r.dir)
	shared := liveErr == nil && archiveErr == nil && liveDisk.ID == archiveDisk.ID
	for _, root := range []struct {
		dir   string
		space disk.Space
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
					return eviction{at: i, seen: seen + 1}
				}
				return eviction{at: i, seen: seen}
			}
		}
	}
	return eviction{at: -1, seen: seen}
}

// evict records files[at] and deletes it; a file newer than another still
// present leaves a tombstone first.
func (r *archiver) evict(files []RotatedFile, at int, reason string) error {
	f := files[at]
	e, err := describeStored(f)
	if err != nil {
		return unreadable{err}
	}
	digest, err := fileDigest(f.Path())
	if err != nil {
		return unreadable{err}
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
func describeStored(f RotatedFile) (Event, error) {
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
func (r *archiver) sweep(files []RotatedFile) {
	names, err := Tombstones(r.log.path)
	if err != nil {
		slog.Error("listing security log tombstones; swept at the next pass", "error", err)
		return
	}
	if len(names) == 0 {
		return
	}
	base := filepath.Base(r.log.path)
	ext := filepath.Ext(base)
	for name := range names {
		gone, ok := parseRotated(name, base, ext)
		present := slices.ContainsFunc(files, func(f RotatedFile) bool { return f.Plain() == name })
		if ok && !present && len(files) > 0 && compareAge(gone, files[0]) > 0 {
			continue
		}
		if err := os.Remove(filepath.Join(r.live, name+evictedSuffix)); err != nil {
			slog.Error("removing a security log tombstone", "name", name, "error", err)
		}
	}
}
