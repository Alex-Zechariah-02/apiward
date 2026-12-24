// Durable renames and links on Windows: MoveFileExW with
// MOVEFILE_WRITE_THROUGH returns only once the rename is on disk, which
// os.Rename and os.Link do not ask for.

//go:build windows

package filecheck

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// longPath is the length from which Windows needs the extended-length prefix
// unless long paths are enabled (os/path_windows.go addExtendedPrefix).
const longPath = 248

// Rename renames oldpath to newpath, replacing a file there, and returns once
// the rename is on disk.
func Rename(oldpath, newpath string) error {
	if err := move(oldpath, newpath, windows.MOVEFILE_REPLACE_EXISTING, windows.MoveFileEx); err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	return nil
}

// Place gives the file at oldpath the name newpath, never replacing a file
// there, and returns once the new name is on disk. The old name is gone.
func Place(oldpath, newpath string) error {
	if err := move(oldpath, newpath, 0, windows.MoveFileEx); err != nil {
		return &os.LinkError{Op: "place", Old: oldpath, New: newpath, Err: err}
	}
	return nil
}

// Link makes newpath a hard link to oldpath, never replacing a file there, and
// returns once the new name is on disk. Windows can write only a rename
// through, so the link is made under a temporary name and renamed.
func Link(oldpath, newpath string) error {
	source, err := os.Lstat(oldpath)
	if err != nil {
		return err
	}
	held, err := os.Lstat(newpath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	case os.SameFile(source, held):
		// A rename onto another link of the same file would succeed.
		return &os.LinkError{Op: "link", Old: oldpath, New: newpath, Err: fs.ErrExist}
	}
	// Short, so that it fits beside any name that newpath itself may have.
	temporary := filepath.Join(filepath.Dir(newpath), "."+rand.Text()[:8]+".link")
	if err := os.Link(oldpath, temporary); err != nil {
		return err
	}
	if err := move(temporary, newpath, 0, windows.MoveFileEx); err != nil {
		return errors.Join(&os.LinkError{Op: "link", Old: oldpath, New: newpath, Err: err}, os.Remove(temporary))
	}
	return nil
}

// move renames oldpath to newpath through call with flags, on disk on return.
func move(oldpath, newpath string, flags uint32, call func(from, to *uint16, flags uint32) error) error {
	from, err := pathname(oldpath)
	if err != nil {
		return err
	}
	to, err := pathname(newpath)
	if err != nil {
		return err
	}
	return call(from, to, flags|windows.MOVEFILE_WRITE_THROUGH)
}

func pathname(path string) (*uint16, error) {
	full, err := extended(path)
	if err != nil {
		return nil, err
	}
	return windows.UTF16PtrFromString(full)
}

// extended gives path the extended-length prefix once it is too long for the
// plain form, as os.Rename does.
func extended(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if len(abs) < longPath || strings.HasPrefix(abs, `\\?\`) {
		return abs, nil
	}
	if strings.HasPrefix(abs, `\\`) {
		return `\\?\UNC\` + abs[2:], nil
	}
	return `\\?\` + abs, nil
}
