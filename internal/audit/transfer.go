// Archive transfers check capacity before publishing a copy, account for the replaced file and never replace a different file of the same name.

package audit

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

const unboundedArchive = math.MaxInt64

var errArchiveFull = errors.New("audit archive capacity exhausted")

var errNameTaken = errors.New("audit archive holds a different file of that name")

func (r *archiver) store(f securitylog.File, dir string) (Event, error) {
	name := f.Name
	compress := !f.Packed && !r.plain
	if compress {
		name += securitylog.PackedSuffix
	}
	occupied, err := archiveSize(filepath.Join(dir, name))
	if err != nil {
		return Event{}, err
	}
	room := r.room(occupied)
	var e Event
	switch {
	case compress && room > 0:
		e, err = pack(r.ctx, f.Path(), dir, room)
	case !compress && f.Bytes <= room:
		e, err = place(r.ctx, f, dir)
	default:
		return Event{}, errArchiveFull
	}
	// A renamed file occupies space even if its directory sync fails.
	if e.File != "" {
		r.stored.Add(e.Archived - occupied)
	}
	return e, err
}

// published reports whether the copy of src with SHA-256 digest may be published
// at target: neither target nor its other form, plain or packed, holds a
// different file, as the two forms are one file to every reader. src itself may
// be the other form, when it is packed in place.
func published(ctx context.Context, src, target, digest string) error {
	other, packed := strings.CutSuffix(target, securitylog.PackedSuffix)
	if !packed {
		other += securitylog.PackedSuffix
	}
	if other != src {
		if err := vacant(ctx, other, digest); err != nil {
			return err
		}
	}
	return vacant(ctx, target, digest)
}

// vacant reports whether a copy of the original with SHA-256 digest may be published at target: the name is free, or it holds a copy of the same original.
func vacant(ctx context.Context, target, digest string) error {
	info, err := os.Lstat(target)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	case !info.Mode().IsRegular():
		// A directory or other special file holds the name: the copy cannot be published there, so the rotation stays in the log folder.
		return errNameTaken
	}
	held, err := describeStored(ctx, securitylog.File{Name: filepath.Base(target), Dir: filepath.Dir(target), Packed: strings.HasSuffix(target, securitylog.PackedSuffix)})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return errors.Join(errNameTaken, err)
	}
	if held.Digest != digest {
		return errNameTaken
	}
	return nil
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
func place(ctx context.Context, f securitylog.File, dir string) (Event, error) {
	e, err := describeStored(ctx, f)
	if err != nil {
		return Event{}, err
	}
	target := filepath.Join(dir, f.Name)
	if err := published(ctx, f.Path(), target, e.Digest); err != nil {
		return Event{}, err
	}
	temporary := target + ".tmp"
	if err := copyFile(ctx, f.Path(), temporary); err != nil {
		return Event{}, errors.Join(err, os.Remove(temporary))
	}
	if err := securitylog.Rename(temporary, target); err != nil {
		return Event{}, errors.Join(err, os.Remove(temporary))
	}
	e.Archived = f.Bytes
	return e, securitylog.SyncDir(dir)
}

func copyFile(ctx context.Context, src, dst string) (err error) {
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
	_, err = io.Copy(out, stoppable{ctx, in})
	if err == nil {
		err = out.Sync()
	}
	return errors.Join(err, out.Close())
}
