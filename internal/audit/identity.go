// The archive folder of the audit log as securitylog identifies it: the names of
// the two files, and the listing that leaves out a folder that is not the log's
// own.

package audit

import "github.com/Alex-Zechariah-02/apiward/securitylog"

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

// lister lists a log's rotated files.
type lister func(active, archive string) (Listing, error)

// listOwn lists with list the log's files, those of archive only when it is the
// log's own before and after the listing: its disk can go, or come back,
// meanwhile.
func listOwn(active string, archive *securitylog.Archive, list lister) (Listing, error) {
	away := archive.Check()
	if away == nil {
		found, err := list(active, archive.Dir)
		if err != nil || found.Unlisted != nil {
			return found, err
		}
		if away = archive.Check(); away == nil {
			return found, nil
		}
	}
	found, err := list(active, "")
	found.Unlisted = away
	return found, err
}
