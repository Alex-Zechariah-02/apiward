// Durable renames and folder syncs of the security logs, for the packages
// outside this module that cannot import filecheck.

package securitylog

import "github.com/Alex-Zechariah-02/apiward/internal/filecheck"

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
