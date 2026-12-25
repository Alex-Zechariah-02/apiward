// Durable names in a folder that stays open, so that another folder at its path
// is never touched.

package filecheck

import (
	"errors"
	"os"
	"runtime"
)

// RenameIn renames oldname to newname in root, replacing a file there. On
// Windows the rename is on disk when it returns; on other systems it is durable
// once SyncRoot has synced root.
func RenameIn(root *os.Root, oldname, newname string) error {
	if err := root.Rename(oldname, newname); err != nil || runtime.GOOS != "windows" {
		return err
	}
	// Root renames without write-through; flushing the file writes its metadata, its name included.
	file, err := root.OpenFile(newname, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}

// SyncRoot is SyncDir for the open folder root.
func SyncRoot(root *os.Root) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	handle, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(handle.Sync(), handle.Close())
}
