// Archive transfers check capacity before publishing a copy, account for the replaced file and never replace a different file of the same name.

package audit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

const unboundedArchive = math.MaxInt64

var errArchiveFull = errors.New("audit archive capacity exhausted")

var errNameTaken = errors.New("audit archive holds a different file of that name")

// errDamaged marks a file whose content is not what it should be.
var errDamaged = errors.New("the file is damaged")

// room is how many bytes a copy may take in the archive: any size while the
// log evicts or no bound is set, else the archive's free room plus what the
// name being replaced already holds, since a previous pass may have
// published the destination before recording it.
func (r *archiver) room(occupied int64) int64 {
	if r.log.evict || r.budget <= 0 {
		return unboundedArchive
	}
	return max(0, r.budget-r.stored.Load()) + occupied
}

// deliver copies f into the archive folder, which stays open meanwhile: another
// disk at its path gets nothing. copied is false without an error when the
// archive folder is the log folder, which holds f already.
func (r *archiver) deliver(f securitylog.File) (e placed, copied bool, err error) {
	root, err := r.own.Open()
	if err != nil {
		return placed{}, false, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
		copied = copied && err == nil
	}()
	same, err := securitylog.SameFolder(root.Name(), r.live)
	if err != nil || same {
		return placed{}, false, err
	}
	e, err = r.store(f, root)
	if err == nil {
		// A copy in a folder that is no longer the archive does not count.
		err = r.own.Check()
	}
	return e, err == nil, err
}

// placed is what a copy says of its original, and the file that is the copy.
type placed struct {
	Event
	file os.FileInfo
}

func (r *archiver) store(f securitylog.File, root *os.Root) (placed, error) {
	if err := deletable(f); err != nil {
		return placed{}, err
	}
	name := r.copyName(f)
	compress := name != f.Name
	occupied, err := archiveSize(root, name)
	if err != nil {
		return placed{}, err
	}
	room := r.room(occupied)
	var e placed
	switch {
	case compress && room > 0:
		e, err = packInto(r.ctx, f.Path(), root, room)
	case !compress && f.Bytes <= room:
		e, err = place(r.ctx, f, root)
	default:
		return placed{}, errArchiveFull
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
// be the other form, when it is packed in place. old is the copy at name, nil for
// none.
func published(ctx context.Context, src string, root *os.Root, name, digest string) (old os.FileInfo, err error) {
	other, packed := strings.CutSuffix(name, securitylog.PackedSuffix)
	if !packed {
		other += securitylog.PackedSuffix
	}
	if filepath.Join(root.Name(), other) != src {
		if _, err := vacant(ctx, root, other, digest); err != nil {
			return nil, err
		}
	}
	return vacant(ctx, root, name, digest)
}

// vacant reports whether a copy of the original with SHA-256 digest may be published in root as name: the name is free, or it holds old, a copy of the same original.
func vacant(ctx context.Context, root *os.Root, name, digest string) (old os.FileInfo, err error) {
	info, err := root.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, err
	case !info.Mode().IsRegular():
		// A directory or other special file holds the name: the copy cannot be published there, so the rotation stays in the log folder.
		return nil, errNameTaken
	}
	var held Event
	file, old, err := securitylog.OpenIn(root, name)
	if err == nil {
		held, err = describeFile(ctx, file, strings.HasSuffix(name, securitylog.PackedSuffix))
		err = errors.Join(err, file.Close())
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, errors.Join(errNameTaken, err)
	}
	if held.Digest != digest {
		return nil, errNameTaken
	}
	return old, nil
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
// rename, folder sync) and returns its description. The copy must hold what the
// description says: the bytes under a good header may be damaged.
func place(ctx context.Context, f securitylog.File, root *os.Root) (placed, error) {
	e, err := describeStored(ctx, f)
	if err != nil {
		return placed{}, unreadable(err)
	}
	old, err := published(ctx, f.Path(), root, f.Name, e.Digest)
	if err != nil {
		return placed{}, err
	}
	out, err := securitylog.Temporary(root, f.Name)
	if err != nil {
		return placed{}, err
	}
	temporary := filepath.Base(out.Name())
	err = copyFile(ctx, f.Path(), out)
	if err == nil {
		err = intact(ctx, root, temporary, f.Packed, e)
	}
	var file os.FileInfo
	if err == nil {
		file, err = publish(root, temporary, f.Name, old)
	}
	if err != nil {
		return placed{}, errors.Join(err, root.Remove(temporary))
	}
	e.Archived = f.Bytes
	return placed{e, file}, securitylog.SyncRoot(root)
}

// publish gives the finished file temporary in root the name name, where it
// replaces old alone.
func publish(root *os.Root, temporary, name string, old os.FileInfo) (os.FileInfo, error) {
	file, err := securitylog.PlaceIn(root, temporary, name, old)
	if errors.Is(err, fs.ErrExist) || errors.Is(err, securitylog.ErrChanged) {
		return nil, fmt.Errorf("%w: %w", errNameTaken, err)
	}
	return file, err
}

// intact returns errDamaged unless the file name in root holds the records that
// e describes.
func intact(ctx context.Context, root *os.Root, name string, packed bool, e Event) (err error) {
	digest := ""
	if packed {
		digest, err = securitylog.Sum(root, name, true, e.Bytes)
		if system(err) {
			return err
		}
		if err != nil {
			return errors.Join(errDamaged, err)
		}
	} else {
		file, _, err := securitylog.OpenIn(root, name)
		if err != nil {
			return err
		}
		held, err := describeRecords(ctx, file, "")
		if err := errors.Join(err, file.Close()); err != nil {
			return err
		}
		digest = held.Digest
	}
	if digest != e.Digest {
		return errDamaged
	}
	return nil
}

// copyFile writes the content of src to out, synced, and closes out.
func copyFile(ctx context.Context, src string, out *os.File) (err error) {
	defer func() { err = errors.Join(err, out.Close()) }()
	in, err := filecheck.Open(src)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, in.Close()) }()
	if _, err := io.Copy(out, stoppable{ctx, in}); err != nil {
		return err
	}
	return out.Sync()
}
