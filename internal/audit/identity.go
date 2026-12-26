// The archive folder of the audit log as securitylog identifies it: the names of
// the two files, and the listing that leaves out a folder that is not the log's
// own.

package audit

import (
	"os"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

const (
	// identityFile names the ID file in the archive folder.
	identityFile = ".apiward-archive"
	// identitySuffix ends the name of the log folder's file about its archive.
	identitySuffix = ".archive"
)

// ArchiveFile is the path of the log folder's file about the archive of the
// log at active.
func ArchiveFile(active string) string { return active + identitySuffix }

// archiveOf is the archive folder dir of the log at active.
func archiveOf(active, dir string) *securitylog.Archive {
	return &securitylog.Archive{Dir: dir, Link: ArchiveFile(active), Mark: identityFile}
}

// files lists the log's rotated files with list.
func (r *archiver) files(list lister) (Listing, error) {
	return listOwn(r.log.path, r.own, list)
}

// folder opens the archive folder for one listing.
type folder func() (*os.Root, error)

// lister lists a log's rotated files, those of archive (nil for none) included.
type lister func(active string, archive folder) (Listing, error)

// listOwn lists with list the log's files, those of archive only when it is the
// log's own: the open folder is checked, and so is the path after the listing, as
// the disk can go meanwhile.
func listOwn(active string, archive *securitylog.Archive, list lister) (Listing, error) {
	found, err := list(active, archive.Open)
	if err != nil || found.Unlisted != nil {
		return found, err
	}
	away := archive.Check()
	if away == nil {
		return found, nil
	}
	found, err = list(active, nil)
	found.Unlisted = away
	return found, err
}
