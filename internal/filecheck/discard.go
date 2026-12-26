// Deleting a damaged file that another process may be replacing.

package filecheck

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// Discard deletes the file name in dir unless keep accepts its content, of
// which it reads at most limit bytes. It never deletes a file that another
// process put in the place of the one it judged, if every process deletes
// through Discard and places through Place: a lock on the file itself orders
// them and ends with the process that holds it. A lock already held is an error.
// A file that is missing or was replaced is none: the caller reads the name
// again.
func Discard(dir, name string, limit int64, keep func([]byte) bool) (err error) {
	// On Windows a file opened through a Root can be deleted while it is open.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	file, err := root.OpenFile(name, os.O_RDWR, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	if err := lock(file); err != nil {
		return fmt.Errorf("locking %s: %w", file.Name(), err)
	}
	held, err := file.Stat()
	if err != nil {
		return err
	}
	named, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !os.SameFile(held, named) {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(file, limit))
	if err != nil || keep(data) {
		return err
	}
	return root.Remove(name)
}
