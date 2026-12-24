// One moment's audit files for a reader beside the writer: the active file is
// opened first and rotated files are listed after it, so a rotation in between
// can only add a file that the open one already is.

package audit

import (
	"errors"
	"io/fs"
	"os"
	"slices"
	"sync"
	"time"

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
	holders *holders
}

// holders are the readers that keep files of a Snapshot open after it.
type holders struct {
	mu       sync.Mutex
	releases map[*func()]struct{}
}

// release has every holder close the files it can do without.
func (h *holders) release() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for release := range h.releases {
		(*release)()
	}
}

// OnPressure has release called before each file the log deletes for disk
// pressure, until stop returns: a deleted file that stays open frees no space,
// and the log would delete newer files instead. read calls it before it
// returns. release must not call stop.
func (s Snapshot) OnPressure(release func()) (stop func()) {
	h := s.holders
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.releases == nil {
		h.releases = map[*func()]struct{}{}
	}
	h.releases[&release] = struct{}{}
	return func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		delete(h.releases, &release)
	}
}

// Snapshot calls read with the files of one moment. The archiver removes none
// of them until read returns, so read opens those it needs later; an open file
// outlives its removal. read closes Active. The writer waits only while the
// active file is opened.
func (a *AuditLog) Snapshot(read func(Snapshot) error) error {
	a.removal.Lock()
	defer a.removal.Unlock()
	a.turn.Lock()
	active, err := OpenShared(a.path)
	last, synced := a.lastName, a.snapshot().active
	a.turn.Unlock()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	s, err := a.list(active, last)
	if err != nil {
		if active != nil {
			err = errors.Join(err, active.Close())
		}
		return err
	}
	s.Synced = synced
	return read(s)
}

// list completes the snapshot of the moment active was opened, when last was
// the time in the newest rotated name.
func (a *AuditLog) list(active *os.File, last time.Time) (Snapshot, error) {
	found, err := a.lister(a.path, a.ArchivePath())
	if err != nil {
		return Snapshot{}, err
	}
	evicted, err := Tombstones(a.path)
	if err != nil {
		return Snapshot{}, err
	}
	s := Snapshot{Listing: found, Path: a.path, Evicted: evicted, holders: &a.holders}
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
		if s.Listing, err = a.lister(a.path, a.ArchivePath()); err != nil {
			return s, err
		}
		s.Files, err = olderFiles(s.Files, active)
	}
	return s, err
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
