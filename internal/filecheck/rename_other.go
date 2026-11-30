// Renames where a directory sync makes them durable: plain rename(2).

//go:build !windows

package filecheck

import "os"

// Rename renames oldpath to newpath, replacing a file there. The rename is
// durable once SyncDir has synced its directory.
func Rename(oldpath, newpath string) error {
	return os.Rename(oldpath, newpath)
}
