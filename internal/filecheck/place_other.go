// Place on the other systems with hard links.

//go:build !windows && !linux

package filecheck

import "os"

// Place gives the file at oldpath the name newpath, never replacing a file
// there. The old name stays for the caller to remove, and the new one is
// durable once SyncDir has synced its directory.
func Place(oldpath, newpath string) error {
	return os.Link(oldpath, newpath)
}
