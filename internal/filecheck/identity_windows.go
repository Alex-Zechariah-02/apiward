// File identity, single-link, reparse-point, and lock-file checks on Windows.

//go:build windows

package filecheck

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// ResolveDir resolves symbolic links and NTFS directory junctions in dir.
func ResolveDir(dir string) (resolved string, err error) {
	ptr, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(
		ptr,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, windows.CloseHandle(h)) }()
	return finalPath(h, dir)
}

func finalPath(h windows.Handle, path string) (string, error) {
	// 0 selects FILE_NAME_NORMALIZED | VOLUME_NAME_DOS.
	const (
		finalNameDOS = 0
		maxPathUTF16 = 32768
	)
	size := uint32(windows.MAX_PATH)
	buf := make([]uint16, size)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], size, finalNameDOS)
		if err != nil {
			return "", err
		}
		if n < size {
			resolved := stripExtendedPrefix(windows.UTF16ToString(buf[:n]))
			return filepath.Clean(resolved), nil
		}
		if n >= maxPathUTF16 {
			return "", fmt.Errorf("%s resolved path exceeds %d UTF-16 code units", path, maxPathUTF16)
		}
		size = n + 1
		buf = make([]uint16, size)
	}
}

// CanonicalPath returns the canonical long path for base inside resolvedDir so
// Windows 8.3 short aliases derive the same lock path as the long filename.
func CanonicalPath(resolvedDir, base string) (canonical string, unsafe bool, err error) {
	candidate := filepath.Join(resolvedDir, base)
	info, err := os.Lstat(candidate)
	if errors.Is(err, fs.ErrNotExist) {
		return candidate, false, nil
	}
	if err != nil {
		return "", false, err
	}
	reparse, err := isReparsePath(candidate)
	if err != nil {
		return "", false, err
	}
	if reparse {
		return "", true, fmt.Errorf("%s is a reparse point or link", candidate)
	}
	if !info.Mode().IsRegular() {
		return "", true, fmt.Errorf("%s is not a regular file", candidate)
	}
	h, err := openMeta(candidate)
	if err != nil {
		return "", false, err
	}
	defer func() { err = errors.Join(err, windows.CloseHandle(h)) }()
	final, err := finalPath(h, candidate)
	if err != nil {
		return "", false, err
	}
	return final, false, nil
}

// CanonicalFile returns the canonical long path of an already-opened file handle.
func CanonicalFile(file *os.File) (string, error) {
	return finalPath(windows.Handle(file.Fd()), file.Name())
}

func stripExtendedPrefix(p string) string {
	if rest, ok := strings.CutPrefix(p, `\\?\UNC\`); ok {
		return `\\` + rest
	}
	return strings.TrimPrefix(p, `\\?\`)
}

// SinglePath verifies that path, if it exists, is a regular disk file with one
// link and no reparse point at the leaf.
func SinglePath(path string) (exists bool, unsafe bool, err error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	reparse, err := isReparsePath(path)
	if err != nil {
		return true, false, err
	}
	if reparse {
		return true, true, fmt.Errorf("%s is a reparse point or link", path)
	}
	if !info.Mode().IsRegular() {
		return true, true, fmt.Errorf("%s is not a regular file", path)
	}
	h, err := openMeta(path)
	if err != nil {
		return true, false, err
	}
	defer func() { err = errors.Join(err, windows.CloseHandle(h)) }()
	if bad, err := checkHandle(h, path); err != nil {
		return true, bad, err
	}
	return true, false, nil
}

// SingleFile verifies that the open descriptor is a regular disk file with one
// link and no reparse point.
func SingleFile(file *os.File) (os.FileInfo, bool, error) {
	info, err := file.Stat()
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, true, fmt.Errorf("%s is not a regular file", file.Name())
	}
	// Populate NTFS volume and file index now, before any later change.
	os.SameFile(info, info)
	if bad, err := checkHandle(windows.Handle(file.Fd()), file.Name()); err != nil {
		return nil, bad, err
	}
	return info, false, nil
}

// OpenLock opens or creates path without following a reparse point at the leaf.
func OpenLock(path string) (file *os.File, unsafe bool, err error) {
	reparse, err := isReparsePath(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return nil, false, err
	}
	if reparse {
		return nil, true, fmt.Errorf("%s is a reparse point or link", path)
	}
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, true, err
	}
	h, err := windows.CreateFile(
		ptr,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, false, err
	}
	return os.NewFile(uintptr(h), path), false, nil
}

// PinDir captures the directory identity without keeping a handle open on
// Windows, where an open directory handle blocks folder renames.
func PinDir(dir string) (*os.File, os.FileInfo, bool, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, nil, UnsafeDir(err), err
	}
	reparse, err := isReparsePath(dir)
	if err != nil {
		return nil, nil, false, err
	}
	if reparse || !info.IsDir() {
		return nil, nil, true, fmt.Errorf("%s is not a plain directory", dir)
	}
	os.SameFile(info, info)
	return nil, info, false, nil
}

// SameDir verifies that path still refers to the pinned directory info and is
// not a reparse point.
func SameDir(path string, want os.FileInfo) error {
	reparse, err := isReparsePath(path)
	if err != nil {
		return err
	}
	if reparse {
		return fmt.Errorf("%s is a reparse point", path)
	}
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
	return errors.Is(err, syscall.ENOTDIR)
}

func isReparsePath(path string) (bool, error) {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil {
		return false, err
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, nil
}

func openMeta(path string) (windows.Handle, error) {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(
		ptr,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
}

func checkHandle(h windows.Handle, path string) (unsafe bool, err error) {
	ft, err := windows.GetFileType(h)
	if err != nil {
		return false, err
	}
	if ft != windows.FILE_TYPE_DISK {
		return true, fmt.Errorf("%s is not a regular disk file", path)
	}
	var bhfi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bhfi); err != nil {
		return false, err
	}
	if bhfi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return true, fmt.Errorf("%s is a reparse point or link", path)
	}
	if bhfi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return true, fmt.Errorf("%s is a directory", path)
	}
	if bhfi.NumberOfLinks != 1 {
		return true, fmt.Errorf("%s has %d links, want 1", path, bhfi.NumberOfLinks)
	}
	return false, nil
}
