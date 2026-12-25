// Place on Linux: a hard link, or a rename that refuses an existing name on a
// file system without hard links (exFAT, some network shares).

package filecheck

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Place gives the file at oldpath the name newpath, never replacing a file
// there. The old name may stay for the caller to remove, and the new one is
// durable once SyncDir has synced its directory.
func Place(oldpath, newpath string) error {
	return place(oldpath, newpath, os.Link)
}

// place is Place with the hard link made by link.
func place(oldpath, newpath string, link func(oldname, newname string) error) error {
	err := link(oldpath, newpath)
	if !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EOPNOTSUPP) && !errors.Is(err, unix.ENOSYS) {
		return err
	}
	if err := unix.Renameat2(unix.AT_FDCWD, oldpath, unix.AT_FDCWD, newpath, unix.RENAME_NOREPLACE); err != nil {
		return &os.LinkError{Op: "place", Old: oldpath, New: newpath, Err: err}
	}
	return nil
}
