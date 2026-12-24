// Renames and links where a directory sync makes them durable: plain
// rename(2) and link(2).

//go:build !windows

package filecheck

import "os"

// Rename renames oldpath to newpath, replacing a file there. The rename is
// durable once SyncDir has synced its directory.
func Rename(oldpath, newpath string) error {
	return os.Rename(oldpath, newpath)
}

// Place gives the file at oldpath the name newpath, never replacing a file
// there. The old name stays for the caller to remove, and the new one is
// durable once SyncDir has synced its directory.
func Place(oldpath, newpath string) error {
	return os.Link(oldpath, newpath)
}

// Link makes newpath a hard link to oldpath, never replacing a file there. The
// link is durable once SyncDir has synced its directory.
func Link(oldpath, newpath string) error {
	return os.Link(oldpath, newpath)
}
