// Durable directory entries: a new, renamed or removed name survives a
// power cut on Linux only once its directory is synced.

package filecheck

import (
	"errors"
	"os"
	"runtime"
)

// SyncDir makes the names created, renamed or removed in dir durable
// (fsync(2) on the directory). Windows cannot flush a directory handle, so
// there it does nothing: Rename and Link write the new name through
// themselves, and a removal is on disk only once NTFS writes its log.
func SyncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	// #nosec G304 -- the folder of a file the gateway wrote
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(handle.Sync(), handle.Close())
}
