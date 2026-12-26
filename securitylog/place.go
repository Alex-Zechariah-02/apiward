// Giving a finished temporary file its name: a file that arrived there meanwhile
// stays.

package securitylog

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

// PlaceIn gives the file temporary in root the name name and returns the file that
// then has it. old is the file at name that the caller read and may replace, nil
// for a free name. When the name holds any other file, the error wraps fs.ErrExist
// or ErrChanged and both files stay. SyncRoot then makes the name durable.
func PlaceIn(root *os.Root, temporary, name string, old os.FileInfo) (os.FileInfo, error) {
	made, err := root.Lstat(temporary)
	if err != nil {
		return nil, err
	}
	if old == nil {
		err = take(root, temporary, name)
	} else {
		err = replace(root, temporary, name, old)
	}
	if err != nil {
		return nil, err
	}
	named, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	return named, Unchanged(made, named)
}

// take never replaces a file. The paths can name another folder by now: that one
// has no file temporary, so nothing is placed there.
func take(root *os.Root, temporary, name string) error {
	if err := filecheck.Place(filepath.Join(root.Name(), temporary), filepath.Join(root.Name(), name)); err != nil {
		return err
	}
	// A hard link leaves the old name.
	if err := root.Remove(temporary); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// replace replaces the file old alone.
func replace(root *os.Root, temporary, name string, old os.FileInfo) error {
	now, err := root.Lstat(name)
	if err != nil {
		return err
	}
	// Looked at last, so only a change in this instant is missed.
	if err := Unchanged(old, now); err != nil {
		return err
	}
	return filecheck.RenameIn(root, temporary, name)
}
