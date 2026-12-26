// Telling whether a file is still the one that was read, before it is deleted or
// replaced.

package securitylog

import (
	"errors"
	"os"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

// ErrChanged marks a file that is not the one read before.
var ErrChanged = errors.New("the file changed or another one took its place")

// Look returns what the file at path is now, for Unchanged. It follows no link.
func Look(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	// Windows reads the identity at the first comparison, which must not come after a change.
	if !os.SameFile(info, info) {
		return nil, &os.PathError{Op: "identify", Path: path, Err: ErrChanged}
	}
	return info, nil
}

// Unchanged returns ErrChanged unless before and now, from Look, OpenIn or
// Root.Lstat, are one file with one size and time.
func Unchanged(before, now os.FileInfo) error {
	if os.SameFile(before, now) && before.Size() == now.Size() && before.ModTime().Equal(now.ModTime()) {
		return nil
	}
	return ErrChanged
}

// OpenIn opens the regular file name in root for reading. Unlike Root.Open it
// never waits, as for the writer of a pipe.
func OpenIn(root *os.Root, name string) (*os.File, os.FileInfo, error) {
	return filecheck.OpenIn(root, name)
}
