// Archive transfers check capacity before publishing a copy and account for the replaced file.

package audit

import (
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

const unboundedArchive = math.MaxInt64

var errArchiveFull = errors.New("audit archive capacity exhausted")

func (r *archiver) store(f RotatedFile) (Event, error) {
	name := f.Name
	compress := !f.Packed && !r.plain
	if compress {
		name += packedSuffix
	}
	occupied, err := archiveSize(filepath.Join(r.dir, name))
	if err != nil {
		return Event{}, err
	}
	room := int64(unboundedArchive)
	if !r.log.evict && r.budget > 0 {
		// A previous pass may have published the destination before recording it.
		room = max(0, r.budget-r.stored.Load()) + occupied
	}
	var e Event
	switch {
	case compress && room > 0:
		e, err = pack(f.Path(), r.dir, room)
	case !compress && f.Bytes <= room:
		e, err = place(f, r.dir)
	default:
		return Event{}, errArchiveFull
	}
	// A renamed file occupies space even if its directory sync fails.
	if e.File != "" {
		r.stored.Add(e.Archived - occupied)
	}
	return e, err
}

func archiveSize(path string) (int64, error) {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return 0, nil
	case err != nil:
		return 0, err
	case info.Mode().IsRegular():
		return info.Size(), nil
	default:
		return 0, nil
	}
}

// place copies f into dir under the same name (temporary name, sync,
// rename, folder sync) and returns its description.
func place(f RotatedFile, dir string) (Event, error) {
	e, err := describeStored(f)
	if err != nil {
		return Event{}, err
	}
	target := filepath.Join(dir, f.Name)
	temporary := target + ".tmp"
	if err := copyFile(f.Path(), temporary); err != nil {
		return Event{}, errors.Join(err, os.Remove(temporary))
	}
	if err := filecheck.Rename(temporary, target); err != nil {
		return Event{}, errors.Join(err, os.Remove(temporary))
	}
	e.Archived = f.Bytes
	return e, filecheck.SyncDir(dir)
}

// copyFile copies src to a new file dst and syncs it.
func copyFile(src, dst string) (err error) {
	in, err := OpenShared(src)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, in.Close()) }()
	// 0600 keeps an archived file readable only by the gateway's user.
	// #nosec G304 -- a copy in the configured archive folder
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, fileMode)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	return errors.Join(err, out.Close())
}
