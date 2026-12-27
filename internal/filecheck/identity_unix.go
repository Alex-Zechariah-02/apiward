// File identity, single-link, and no-follow lock-file opening on Unix systems.

//go:build !windows

package filecheck

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// ResolveDir resolves symbolic links in dir.
func ResolveDir(dir string) (string, error) {
	return filepath.EvalSymlinks(dir)
}

// CanonicalPath joins resolvedDir and base on Unix, where filenames have no 8.3
// short aliases.
func CanonicalPath(resolvedDir, base string) (string, bool, error) {
	return filepath.Join(resolvedDir, base), false, nil
}

// CanonicalFile is a no-op on Unix, where filenames have no 8.3 short aliases.
func CanonicalFile(*os.File) (string, error) { return "", nil }

// SinglePath verifies that path, if it exists, is a regular file with exactly
// one hard link and no symbolic link at the leaf.
func SinglePath(path string) (exists bool, unsafe bool, err error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR), err
	}
	if !info.Mode().IsRegular() {
		return true, true, fmt.Errorf("%s is not a regular file", path)
	}
	if n, ok := linkCount(info); !ok || n != 1 {
		return true, true, fmt.Errorf("%s has %d links, want 1", path, n)
	}
	return true, false, nil
}

// SingleFile verifies that the open descriptor is a regular file with one link.
func SingleFile(file *os.File) (os.FileInfo, bool, error) {
	info, err := file.Stat()
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, true, fmt.Errorf("%s is not a regular file", file.Name())
	}
	if n, ok := linkCount(info); !ok || n != 1 {
		return nil, true, fmt.Errorf("%s has %d links, want 1", file.Name(), n)
	}
	return info, false, nil
}

// OpenLock opens or creates path with mode 0600 without following a symlink
// or blocking on a FIFO.
func OpenLock(path string) (file *os.File, unsafe bool, err error) {
	// #nosec G304 -- the lock file beside the configured security log
	file, err = os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		bad := errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EISDIR) || errors.Is(err, syscall.ENXIO) || errors.Is(err, syscall.ENOTDIR)
		return nil, bad, err
	}
	return file, false, nil
}

// PinDir opens dir to pin its inode while ownership is held and returns its FileInfo.
func PinDir(dir string) (*os.File, os.FileInfo, bool, error) {
	// #nosec G304 -- the resolved parent folder of the configured security log
	f, err := os.Open(dir)
	if err != nil {
		return nil, nil, UnsafeDir(err), err
	}
	info, err := f.Stat()
	if err != nil {
		return nil, nil, false, errors.Join(err, f.Close())
	}
	if !info.IsDir() {
		return nil, nil, true, errors.Join(fmt.Errorf("%s is not a directory", dir), f.Close())
	}
	return f, info, false, nil
}

// SameDir verifies that path still refers to the pinned directory info without
// passing through a symbolic link at the leaf.
func SameDir(path string, want os.FileInfo) error {
	now, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !now.IsDir() {
		return fmt.Errorf("%s is no longer a directory", path)
	}
	if !os.SameFile(want, now) {
		return fmt.Errorf("%s is no longer the directory that was opened", path)
	}
	return nil
}

// UnsafeDir reports whether err from resolving a parent directory means an
// unsafe path shape rather than a recoverable missing folder or permission error.
func UnsafeDir(err error) bool {
	return errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP)
}

func linkCount(info os.FileInfo) (uint64, bool) {
	sys, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(sys.Nlink), true
}
