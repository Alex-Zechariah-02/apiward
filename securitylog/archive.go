// The identity of a log's archive folder. The folder holds a random ID in one
// file, and the log folder holds that ID and the folder's path in another, so
// the empty mount point of a disconnected disk, or another disk, is never taken
// for the archive. The folder's file is written first: after a crash between
// the two, the next start adopts the folder with the ID that it already has.

package securitylog

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

// maxLink bounds the log folder's file: an ID and the longest path of a system.
const maxLink = 128 << 10

// ErrAway marks an archive folder that is not the one the log uses.
var ErrAway = errors.New("the log archive is away")

// Archive is the archive folder of one log. Set the fields before the first
// call and never change them. Its methods may run at once; one process at a
// time claims with one Link, any number with one Dir.
type Archive struct {
	// Dir is the archive folder as configured, an absolute path.
	Dir string
	// Link is the path of the file in the log folder that names Dir and its ID.
	Link string
	// Mark is the name of the file in Dir that holds the ID.
	Mark string
	// id is the ID that this run uses, nil until the log has one.
	id atomic.Pointer[string]
}

// Claim makes sure that the archive folder is the log's own, and returns an
// error that wraps ErrAway while it is not. A log that names no archive yet, or
// another path, adopts the folder, made when it is missing: it takes the ID
// there, or writes one. Of two processes that adopt one folder at once, both
// take the ID written first; one of them may get an error and claims again. An
// archive that is the log folder needs no identity, as no disk of it can go
// alone.
func (a *Archive) Claim() error {
	id, err := a.known()
	if err != nil {
		return err
	}
	if id != "" {
		a.id.Store(&id)
		return a.verify(id)
	}
	// 0700 keeps the archive folder its owner's.
	if err := os.MkdirAll(a.Dir, 0o700); err != nil {
		return err
	}
	folder, err := filepath.EvalSymlinks(a.Dir)
	if err != nil {
		return err
	}
	same, err := SameFolder(folder, filepath.Dir(a.Link))
	if err != nil || same {
		return err
	}
	id, err = identify(folder, a.Mark)
	if err != nil {
		return err
	}
	if err := a.note(id); err != nil {
		return err
	}
	a.id.Store(&id)
	return nil
}

// Open opens the archive folder and makes sure, as Check does, that the open
// folder is the log's own. Work through the root stays in that folder when
// another disk takes its path. Close it after each operation: an open folder
// blocks an unmount, and a rename on Windows.
func (a *Archive) Open() (*os.Root, error) {
	id, err := a.known()
	if err != nil {
		return nil, err
	}
	if id == "" {
		return openFolder(a.Dir)
	}
	return a.open(id)
}

// Check returns an error while the archive folder is not the log's own, and
// writes nothing. A folder that the log has not adopted yet passes. After a
// Claim its ID counts for the rest of the run: a deleted Link has effect at the
// next start. Call it before and after a listing of the folder, and after a copy
// into it, as the disk can go meanwhile.
func (a *Archive) Check() error {
	id, err := a.known()
	if err != nil || id == "" {
		return err
	}
	return a.verify(id)
}

// known is the ID of this run, else the one that the log folder holds for Dir,
// or "" when it names no archive or another path.
func (a *Archive) known() (string, error) {
	if id := a.id.Load(); id != nil {
		return *id, nil
	}
	data, err := filecheck.Read(a.Link, maxLink, nil)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", a.Link, err)
	}
	id, named, _ := strings.Cut(string(data), "\n")
	named, whole := strings.CutSuffix(named, "\n")
	if !whole || !validMark([]byte(id+"\n")) {
		return "", fmt.Errorf("%w: %s is damaged; to use the folder as the archive, delete that file and start again", ErrAway, a.Link)
	}
	if named != a.Dir {
		return "", nil
	}
	return id, nil
}

// verify returns an error unless Dir is the folder with the ID id.
func (a *Archive) verify(id string) error {
	root, err := a.open(id)
	if err != nil {
		return err
	}
	return root.Close()
}

// open opens Dir, which must be the folder with the ID id.
func (a *Archive) open(id string) (*os.Root, error) {
	root, err := openFolder(a.Dir)
	if err == nil {
		var found string
		found, err = readMark(root, a.Mark)
		if err == nil && found == id {
			return root, nil
		}
		err = errors.Join(err, root.Close())
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, errDamaged) {
		return nil, err
	}
	return nil, fmt.Errorf("%w: %s is not the folder that %s names; connect the archive's disk, or, to use a new disk, delete that file and start again", ErrAway, a.Dir, a.Link)
}

// openFolder opens dir with its links resolved first, so that the root's name
// names the same folder: a name joined to live/link/.. would name live.
func openFolder(dir string) (*os.Root, error) {
	folder, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	return os.OpenRoot(folder)
}

// note writes id and Dir to Link.
func (a *Archive) note(id string) error {
	return a.noteWith(id+"\n"+a.Dir+"\n", a.replaceLink)
}

// oneBlock is the smallest unit of a disk: a file that holds anything has room
// for a text of this length.
const oneBlock = 512

// noteWith writes text to Link with replace, or, when it fits, into the block
// that Link has when a full disk has no room for a second file: files can then
// still move to a new archive.
func (a *Archive) noteWith(text string, replace func(text string) error) error {
	err := replace(text)
	if !NoSpace(err) || len(text) > oneBlock {
		return err
	}
	// 0 creates nothing: a log without a Link needs room for one.
	file, failure := os.OpenFile(a.Link, os.O_WRONLY, 0)
	if errors.Is(failure, fs.ErrNotExist) {
		return err
	}
	if failure != nil {
		return errors.Join(err, failure)
	}
	// The old text names another path, so what a crash leaves is damaged or names
	// another path or the new one: no other disk passes for the archive.
	_, err = file.WriteString(text)
	if err == nil {
		err = file.Truncate(int64(len(text)))
	}
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

// replaceLink writes text to Link through a synced temporary file, so a crash
// leaves the old file or the whole new one. The log folder has one owner, so the
// temporary name is fixed and the next note removes a leftover.
func (a *Archive) replaceLink(text string) error {
	temporary := a.Link + ".tmp"
	if err := os.Remove(temporary); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// 0600 keeps the file its owner's.
	// #nosec G304 -- a file in the configured log folder
	file, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = fill(file, text)
	if err == nil {
		err = Rename(temporary, a.Link)
	}
	if err != nil {
		return errors.Join(err, os.Remove(temporary))
	}
	return SyncDir(filepath.Dir(a.Link))
}

// fill writes text to file, synced, and closes it.
func fill(file *os.File, text string) error {
	_, err := file.WriteString(text)
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

// SameFolder reports whether a and b name one folder, also through a link, a
// junction or another spelling. An identity it cannot read is an error, never a
// different folder: an archiver would copy a file onto itself and delete the
// copy.
func SameFolder(a, b string) (bool, error) {
	// Links resolve first: a path such as live/link/.. names the link target's parent, not live.
	a, err := filepath.EvalSymlinks(a)
	if err != nil {
		return false, err
	}
	b, err = filepath.EvalSymlinks(b)
	if err != nil {
		return false, err
	}
	if a == b {
		return true, nil
	}
	first, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	second, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	return os.SameFile(first, second), nil
}
