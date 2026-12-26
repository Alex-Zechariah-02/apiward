// Whether a file can be deleted on other systems: its folder decides.

//go:build !windows

package filecheck

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Deletable returns the error that keeps the file at path from being deleted
// now, and deletes nothing. A deletion can still fail after it.
func Deletable(path string) error {
	dir := filepath.Dir(path)
	if err := unix.Faccessat(unix.AT_FDCWD, dir, unix.W_OK|unix.X_OK, unix.AT_EACCESS); err != nil {
		return &os.PathError{Op: "change", Path: dir, Err: err}
	}
	return nil
}
