// One moment's audit files for a reader beside the writer: the active file is
// opened first and rotated files are listed after it, so a rotation in between
// can only add a file that the open one already is.

package audit

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// Snapshot is the log's files at the moment Active was opened. Active is nil
// when the active file was absent, and its first Synced bytes were synced.
// Evicted holds the names of the tombstones.
type Snapshot struct {
	Listing
	Path    string
	Active  LogReader
	Synced  int64
	Evicted map[string]bool
	// Newest is the newest file that the log has evicted since its start, ""
	// for none.
	Newest string
	// Doubts are the files that failed writes left, until a record names them.
	Doubts []Doubt
}

// Exclusions knows what a failed write took out of the log before a record says it.
func (s *Snapshot) Exclusions() *Exclusions {
	x := NewExclusions(s.Path)
	for _, d := range s.Doubts {
		x.exclude(d.File, span{d.End, toEnd})
	}
	return x
}

// Snapshot calls read with the files of one moment. The archiver removes none
// of them until read returns, which delays its deletions for disk space too, so
// a long reader takes the listing only and opens each file later. read closes
// Active. The writer waits only while the active file is opened. The listing
// ends with ctx's error when ctx ends. A log that is not open has no files to read.
func (a *AuditLog) Snapshot(ctx context.Context, read func(Snapshot) error) error {
	if a.unopened() {
		return errNotOpen
	}
	a.removal.Lock()
	defer a.removal.Unlock()
	a.turn.Lock()
	active, err := filecheck.Open(a.path)
	last, usage, own := a.lastName, a.snapshot(), a.activeInfo
	a.turn.Unlock()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var s Snapshot
	if err = checkFile(active, own); err == nil {
		s, err = a.list(ctx, active, last)
	}
	if err != nil {
		if active != nil {
			err = errors.Join(err, active.Close())
		}
		return err
	}
	s.Synced, s.Doubts = usage.active, usage.doubts
	return read(s)
}

// checkFile returns an error when active, nil for none, is not the log's file own: another
// program put it at the path, and the synced end is not about it.
func checkFile(active *os.File, own os.FileInfo) error {
	if active == nil {
		return nil
	}
	info, err := active.Stat()
	if err != nil {
		return err
	}
	if own == nil || !os.SameFile(info, own) {
		return fmt.Errorf("%s is not the file that the log writes", active.Name())
	}
	return nil
}

// list completes the snapshot of the moment active was opened, when last was
// the time in the newest rotated name.
func (a *AuditLog) list(ctx context.Context, active *os.File, last time.Time) (Snapshot, error) {
	found, err := a.rotations(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	evicted, err := Tombstones(a.path)
	if err != nil {
		return Snapshot{}, err
	}
	s := Snapshot{Listing: found, Path: a.path, Evicted: evicted, Newest: a.newest}
	if active == nil {
		return s, nil
	}
	s.Active = plainLog{active}
	a.turn.Lock()
	rotated := !a.lastName.Equal(last)
	a.turn.Unlock()
	if rotated {
		// The first listing can hold the archived copy of active without the
		// file itself; a removal waits, so this one holds the file.
		if s.Listing, err = a.rotations(ctx); err != nil {
			return s, err
		}
		s.Files, err = olderFiles(s.Files, active)
	}
	return s, err
}

// rotations lists the rotated files of this moment.
func (a *AuditLog) rotations(ctx context.Context) (Listing, error) {
	if a.archive == nil {
		return a.lister(ctx, a.path, nil)
	}
	found, err := a.archive.files(func(active string, archive folder) (Listing, error) { return a.lister(ctx, active, archive) })
	if known := a.archive.known.Load(); known != nil {
		found = prefer(ctx, found, *known)
	}
	return found, err
}

// olderFiles returns the files, listed oldest first, that rotated before
// active did.
func olderFiles(files []securitylog.File, active *os.File) ([]securitylog.File, error) {
	held, err := active.Stat()
	if err != nil {
		return nil, err
	}
	for i, f := range slices.Backward(files) {
		if f.Archived || f.Packed {
			continue
		}
		info, err := os.Lstat(f.Path())
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if os.SameFile(info, held) {
			return files[:i], nil
		}
	}
	return files, nil
}
