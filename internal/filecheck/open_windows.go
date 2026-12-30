// How a file is opened for reading on Windows: with delete sharing, so a read
// never blocks a rename, a move or a deletion of the file, and none of them
// blocks the read. os.Open shares read and write access only.

package filecheck

import (
	"os"

	"golang.org/x/sys/windows"
)

const readFlags = os.O_RDONLY

const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

// Open opens the file at path for reading. Renaming or deleting it while it is
// open succeeds; the open handle keeps reading the same file.
func Open(path string) (*os.File, error) {
	name, err := pathname(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, shareAll, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(handle), path), nil
}
