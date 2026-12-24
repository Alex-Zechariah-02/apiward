// The identity of the archive folder. The folder holds a random ID in
// .apiward-archive, and the log folder holds that ID and the folder's path in
// <audit_log>.archive, so the empty mount point of a disconnected disk, or
// another disk, is never taken for the archive. The folder's file is written
// first: after a crash between the two, the next start adopts the folder with
// the ID that it already has.

package audit

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

const (
	// identityFile names the ID file in the archive folder.
	identityFile = ".apiward-archive"
	// identitySuffix ends the name of the log folder's file about its archive.
	identitySuffix = ".archive"
	// identityLength is the length of an ID, as NewRequestID returns it.
	identityLength = 32
	// maxIdentity bounds either file: an ID and the longest path of a system.
	maxIdentity = 128 << 10
)

// errAway marks an archive folder that is not the one the log uses.
var errAway = errors.New("the audit archive is away")

// ArchiveFile is the path of the log folder's file about the archive of the
// log at active.
func ArchiveFile(active string) string { return active + identitySuffix }

// linked is the ID that the log folder of active holds for the archive folder
// dir, or "" when it names no archive or another path.
func linked(active, dir string) (string, error) {
	path := ArchiveFile(active)
	data, err := filecheck.Read(path, maxIdentity, nil)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", path, err)
	}
	id, named, _ := strings.Cut(string(data), "\n")
	named, whole := strings.CutSuffix(named, "\n")
	if !whole || !validIdentity(id) {
		return "", fmt.Errorf("%w: %s is damaged; to use the folder as the archive, delete that file and start the gateway again", errAway, path)
	}
	if named != dir {
		return "", nil
	}
	return id, nil
}

// identityOf is the ID in the archive folder dir, or "" when it holds none.
func identityOf(dir string) (string, error) {
	folder, err := resolveFolder(dir)
	if err != nil {
		return "", err
	}
	data, err := filecheck.Read(filepath.Join(folder, identityFile), maxIdentity, nil)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if id := strings.TrimSuffix(string(data), "\n"); validIdentity(id) {
		return id, nil
	}
	return "", nil
}

func validIdentity(id string) bool {
	return len(id) == identityLength && strings.Trim(id, "0123456789abcdef") == ""
}

// verify returns an error unless dir is the archive folder with the ID id, the
// one that the log at active uses.
func verify(active, dir, id string) error {
	found, err := identityOf(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if found == id {
		return nil
	}
	return fmt.Errorf("%w: %s is not the folder that %s names; connect the archive's disk, or, to use a new disk, delete that file and start the gateway again", errAway, dir, ArchiveFile(active))
}

// checkLinked is verify with the ID that the log folder holds; an archive that
// it does not name yet passes.
func checkLinked(active, dir string) error {
	id, err := linked(active, dir)
	if err != nil || id == "" {
		return err
	}
	return verify(active, dir, id)
}

// adopt links dir, whose resolved path is folder, to the log at active and
// returns its ID, which it writes first when the folder has none.
func adopt(active, dir, folder string) (string, error) {
	id, err := identityOf(folder)
	if err != nil {
		return "", err
	}
	if id == "" {
		id = NewRequestID()
		if err := publish(filepath.Join(folder, identityFile), id+"\n"); err != nil {
			return "", err
		}
	}
	return id, publish(ArchiveFile(active), id+"\n"+dir+"\n")
}

// publish writes text to path through a synced temporary file, so a crash
// leaves the old file or the whole new one.
func publish(path, text string) error {
	temporary := path + ".tmp"
	if err := os.Remove(temporary); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// 0600 keeps the file the gateway's own.
	// #nosec G304 -- a file in the configured audit folders
	file, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return err
	}
	_, err = file.WriteString(text)
	if err == nil {
		err = file.Sync()
	}
	err = errors.Join(err, file.Close())
	if err == nil {
		err = securitylog.Rename(temporary, path)
	}
	if err != nil {
		return errors.Join(err, os.Remove(temporary))
	}
	return securitylog.SyncDir(filepath.Dir(path))
}

// claim makes sure that the archive folder is the log's own. A log that names
// no archive yet, or another path, adopts the folder, made when it is missing.
// One that is the log folder needs no identity, as no disk of it can go alone.
func (r *archiver) claim() error {
	id := r.id.Load()
	if id == nil {
		held, err := linked(r.log.path, r.dir)
		if err != nil {
			return err
		}
		if held != "" {
			id = &held
			r.id.Store(id)
		}
	}
	if id != nil {
		return verify(r.log.path, r.dir, *id)
	}
	// 0700 keeps the archive folder the gateway's own.
	if err := os.MkdirAll(r.dir, 0o700); err != nil {
		return err
	}
	folder, err := resolveFolder(r.dir)
	if err != nil {
		return err
	}
	same, err := sameFolder(folder, r.live)
	if err != nil || same {
		return err
	}
	adopted, err := adopt(r.log.path, r.dir, folder)
	if err != nil {
		return err
	}
	r.id.Store(&adopted)
	return nil
}

// check returns an error while the archive folder is not the log's own. The ID
// of this run counts: a deleted <audit_log>.archive has effect at the next start.
func (r *archiver) check() error {
	if id := r.id.Load(); id != nil {
		return verify(r.log.path, r.dir, *id)
	}
	return checkLinked(r.log.path, r.dir)
}

// files lists the log's rotated files with list.
func (r *archiver) files(list lister) (Listing, error) {
	return listOwn(r.log.path, r.dir, list, r.check)
}

// lister lists a log's rotated files.
type lister func(active, archive string) (Listing, error)

// listOwn lists with list the log's files, those of archive only when check
// accepts that folder before and after the listing: its disk can go, or come
// back, meanwhile.
func listOwn(active, archive string, list lister, check func() error) (Listing, error) {
	away := check()
	if away == nil {
		found, err := list(active, archive)
		if err != nil || found.Unlisted != nil {
			return found, err
		}
		if away = check(); away == nil {
			return found, nil
		}
	}
	found, err := list(active, "")
	found.Unlisted = away
	return found, err
}
