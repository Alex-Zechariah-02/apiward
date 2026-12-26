// Place on Linux: a hard link, or a rename that refuses an existing name on a
// file system without hard links (exFAT, some network shares), or a rename over
// an empty file made for it where that rename is unknown (some FUSE mounts).

package filecheck

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// Place gives the file at oldpath the name newpath, never replacing a file
// there. The old name may stay for the caller to remove, and the new one is
// durable once SyncDir has synced its directory.
func Place(oldpath, newpath string) error {
	return place(oldpath, newpath, os.Link, renameNew)
}

// renameNew is a rename that refuses an existing name.
func renameNew(oldpath, newpath string) error {
	return unix.Renameat2(unix.AT_FDCWD, oldpath, unix.AT_FDCWD, newpath, unix.RENAME_NOREPLACE)
}

// place is Place with the hard link made by link and the rename by rename.
func place(oldpath, newpath string, link, rename func(oldname, newname string) error) error {
	err := link(oldpath, newpath)
	if !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EOPNOTSUPP) && !errors.Is(err, unix.ENOSYS) {
		return err
	}
	err = rename(oldpath, newpath)
	// rename(2): EINVAL is a file system that does not know the flag.
	if errors.Is(err, unix.EINVAL) {
		return replaceEmpty(oldpath, newpath, os.Rename)
	}
	if err != nil {
		return &os.LinkError{Op: "place", Old: oldpath, New: newpath, Err: err}
	}
	return nil
}

// replaceEmpty takes the name newpath with an empty file, which fails when the
// name exists, and renames oldpath over it with rename. It holds the lock of
// Discard meanwhile, so no process deletes the empty file as a damaged one and
// places its own, which the rename would replace. A crash between the two leaves
// the empty file.
func replaceEmpty(oldpath, newpath string, rename func(oldname, newname string) error) (err error) {
	// #nosec G304 -- a name beside a file the gateway wrote
	file, err := os.OpenFile(newpath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	// Open until the end, so that no other file can get its inode number.
	defer func() { err = errors.Join(err, file.Close()) }()
	if err := claim(file, newpath); err != nil {
		return err
	}
	failure := rename(oldpath, newpath)
	if failure == nil {
		return nil
	}
	if err := holds(file, newpath); err != nil {
		return errors.Join(failure, err)
	}
	return errors.Join(failure, os.Remove(newpath))
}

// claim locks file, just made at path, and makes sure that it is still there:
// Discard may have deleted it before the lock.
func claim(file *os.File, path string) error {
	err := lock(file)
	if errors.Is(err, unix.EWOULDBLOCK) {
		// The process that holds the lock deletes the file.
		return fmt.Errorf("placing %s: another process deletes the file there: %w", path, err)
	}
	if err != nil {
		// Without locks Discard deletes nothing, so the name is still this call's.
		return errors.Join(fmt.Errorf("locking %s: %w", path, err), os.Remove(path))
	}
	return holds(file, path)
}

// holds returns an error unless path names the open file.
func holds(file *os.File, path string) error {
	made, err := file.Stat()
	if err != nil {
		return err
	}
	named, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(made, named) {
		return fmt.Errorf("placing %s: another process put a file there", path)
	}
	return nil
}
