// Whether a file can be deleted on Windows: another program that holds it open
// without sharing deletion refuses it.

package filecheck

import (
	"os"

	"golang.org/x/sys/windows"
)

// Deletable returns the error that keeps the file at path from being deleted
// now, and deletes nothing. A deletion can still fail after it.
func Deletable(path string) error {
	name, err := pathname(path)
	if err != nil {
		return err
	}
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	handle, err := windows.CreateFile(name, windows.DELETE, share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return &os.PathError{Op: "open for deletion", Path: path, Err: err}
	}
	return windows.CloseHandle(handle)
}
