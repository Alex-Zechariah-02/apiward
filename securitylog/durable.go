// Durable renames, folder syncs and the deletion check of the security logs, for
// the packages outside this module that cannot import filecheck.

package securitylog

import (
	"os"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

// Rename replaces the file at newpath with the file at oldpath. On Windows
// the rename is on disk when it returns; on other systems it is durable
// only after SyncDir has synced the directory.
func Rename(oldpath, newpath string) error {
	return filecheck.Rename(oldpath, newpath)
}

// SyncDir makes the names created, renamed or removed in dir durable. On
// Windows it does nothing: Rename writes a rename through itself, and a
// removal is on disk only once NTFS writes its log.
func SyncDir(dir string) error {
	return filecheck.SyncDir(dir)
}

// Deletable returns the error that keeps the file at path from being deleted
// now, and deletes nothing. A deletion can still fail after it.
func Deletable(path string) error {
	return filecheck.Deletable(path)
}

// RenameIn is Rename for two names in the open folder root, as Archive.Open
// returns it; SyncRoot is its SyncDir.
func RenameIn(root *os.Root, oldname, newname string) error {
	return filecheck.RenameIn(root, oldname, newname)
}

// SyncRoot is SyncDir for the open folder root.
func SyncRoot(root *os.Root) error {
	return filecheck.SyncRoot(root)
}
