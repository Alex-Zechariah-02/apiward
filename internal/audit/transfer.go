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

// deliver copies f into the archive folder, which stays open meanwhile: another
// disk at its path gets nothing. copied is false without an error when the
// archive folder is the log folder, which holds f already.
func (r *archiver) deliver(f securitylog.File) (e Event, copied bool, err error) {
	root, err := r.own.Open()
	if err != nil {
		return Event{}, false, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
		copied = copied && err == nil
	}()
	same, err := securitylog.SameFolder(root.Name(), r.live)
	if err != nil || same {
		return Event{}, false, err
	}
	e, err = r.store(f, root)
	if err == nil {
		// A copy in a folder that is no longer the archive does not count.
		err = r.own.Check()
	}
	return e, err == nil, err
}

func (r *archiver) store(f securitylog.File, root *os.Root) (Event, error) {
	name := r.copyName(f)
	compress := name != f.Name
	occupied, err := archiveSize(root, name)
	if err != nil {
		return Event{}, err
	}
	room := r.room(occupied)
	var e Event
	switch {
	case compress && room > 0:
		e, err = packInto(r.ctx, f.Path(), root, room)
	case !compress && f.Bytes <= room:
		e, err = place(r.ctx, f, root)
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
// in root as name: neither name nor its other form, plain or packed, holds a
// different file, as the two forms are one file to every reader. src itself may
// be the other form, when it is packed in place.
func published(ctx context.Context, src string, root *os.Root, name, digest string) error {
	other, packed := strings.CutSuffix(name, securitylog.PackedSuffix)
	if !packed {
		other += securitylog.PackedSuffix
	}
	if filepath.Join(root.Name(), other) != src {
		if err := vacant(ctx, root, other, digest); err != nil {
			return err
		}
	}
	return vacant(ctx, root, name, digest)
}

// vacant reports whether a copy of the original with SHA-256 digest may be published in root as name: the name is free, or it holds a copy of the same original.
func vacant(ctx context.Context, root *os.Root, name, digest string) error {
	info, err := root.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	case !info.Mode().IsRegular():
		// A directory or other special file holds the name: the copy cannot be published there, so the rotation stays in the log folder.
		return errNameTaken
	}
	var held Event
	file, err := root.Open(name)
	if err == nil {
		held, err = describeFile(ctx, file, strings.HasSuffix(name, securitylog.PackedSuffix))
		err = errors.Join(err, file.Close())
	}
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

func archiveSize(root *os.Root, name string) (int64, error) {
	info, err := root.Lstat(name)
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

// place copies f into root under the same name (temporary name, sync,
// rename, folder sync) and returns its description.
func place(ctx context.Context, f securitylog.File, root *os.Root) (Event, error) {
	e, err := describeStored(ctx, f)
	if err != nil {
		return Event{}, err
	}
	if err := published(ctx, f.Path(), root, f.Name, e.Digest); err != nil {
		return Event{}, err
	}
	temporary := f.Name + ".tmp"
	if err := copyFile(ctx, f.Path(), root, temporary); err != nil {
		return Event{}, errors.Join(err, root.Remove(temporary))
	}
	if err := securitylog.RenameIn(root, temporary, f.Name); err != nil {
		return Event{}, errors.Join(err, root.Remove(temporary))
	}
	e.Archived = f.Bytes
	return e, securitylog.SyncRoot(root)
}

func copyFile(ctx context.Context, src string, root *os.Root, name string) (err error) {
	in, err := OpenShared(src)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, in.Close()) }()
	// 0600 keeps an archived file readable only by the gateway's user.
	out, err := root.OpenFile(name, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, fileMode)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, stoppable{ctx, in})
	if err == nil {
		err = out.Sync()
	}
	return errors.Join(err, out.Close())
}
