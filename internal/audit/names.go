// The audit log's rotated files across the active file's folder and the
// archive folder: securitylog names, scans and ages them (earlier-version
// files LowFirst), and this file merges the copies of one file, lists the
// tombstones of evicted files and picks a name no file holds yet. A
// rotated file lives in the active file's folder until the archiver moves
// it to the archive folder.

package audit

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// evictedSuffix ends an empty tombstone naming a file evicted while older
// files remained; reserveSuffix ends both reserve files' names.
const (
	evictedSuffix = ".evicted"
	reserveSuffix = ".reserve"
)

// CheckName refuses an active file name ending as the log's own files do: a
// compressed file's suffix hides rotated files from the listing and makes the
// active file read as gzip; a tombstone's or reserve's makes it read as one.
func CheckName(active string) error {
	for _, suffix := range []string{securitylog.PackedSuffix, evictedSuffix, reserveSuffix} {
		if strings.HasSuffix(filepath.Base(active), suffix) {
			return fmt.Errorf("the file name must not end with %q", suffix)
		}
	}
	return nil
}

// Companions are the files with fixed names that the log at active writes
// beside itself, each under a temporary name first.
func Companions(active string) []string {
	var paths []string
	for _, path := range []string{reserveName(active), evictReserveName(active), ArchiveFile(active)} {
		paths = append(paths, path, path+".tmp")
	}
	return paths
}

// DefaultArchive is the archive folder of the log at active when none is
// configured.
func DefaultArchive(active string) string {
	return filepath.Join(filepath.Dir(active), "archive")
}

// RotatedFiles lists the rotated files of the active file in its folder and
// in archive ("" for none), oldest first. Copies of one file list once:
// while a file is being compressed both copies exist in the log folder and
// the original is listed, and an archived copy of the same content is not
// listed twice; a different file that shares the plain name stays listed, in
// the same folder too. Between copies in the same format, the live one takes
// precedence, unless it is damaged and the archived one is whole.
// An archive folder that cannot be listed adds nothing: the archiver's probe marks it unavailable.
func RotatedFiles(active, archive string) ([]securitylog.File, error) {
	found, err := ListFiles(active, archive)
	if err != nil {
		return nil, err
	}
	return found.Files, nil
}

// Listing is the rotated files of a log and, in Unlisted, the error that kept
// the configured archive folder from being listed (its files are then
// missing). A folder that does not exist counts: its disk may be away. Hidden
// holds each file left out because it, or the listed file of its plain name in
// the same folder, cannot be read, so the two may differ, or because it is damaged
// and the archived file of its name is whole. Unproven holds those of the last
// kind that nothing proves a copy: their records may be in no listed file. Copies
// are those left out as copies, and Compared the content bytes read to tell them.
type Listing struct {
	Files    []securitylog.File
	Hidden   []securitylog.File
	Unproven []securitylog.File
	Unlisted error
	Compared int64
	Copies   []securitylog.File
}

// ListFiles is RotatedFiles that also reports an unlisted archive folder.
func ListFiles(active, archive string) (Listing, error) {
	if archive == "" {
		return listWhole(active, nil)
	}
	found, err := listWhole(active, func() (*os.Root, error) {
		dir, err := resolveFolder(archive)
		if err != nil {
			return nil, err
		}
		return os.OpenRoot(dir)
	})
	return proven(context.Background(), found), err
}

// listWhole is ListFiles for the archive folder that archive opens, nil for none.
func listWhole(active string, archive folder) (Listing, error) {
	return listFiles(active, archive, func(kept, f securitylog.File) (bool, error) {
		return sameContent(context.Background(), kept, f, describeStored)
	})
}

// listFiles is listWhole in which compare tells whether two files of one plain
// name are copies.
func listFiles(active string, archive folder, compare func(kept, f securitylog.File) (bool, error)) (Listing, error) {
	live := filepath.Dir(active)
	files, err := securitylog.Scan(live, active)
	if err != nil {
		return Listing{}, err
	}
	var unlisted error
	if archive != nil {
		var archived []securitylog.File
		archived, unlisted = scanArchive(archive, active)
		files = append(files, archived...)
	}
	slices.SortFunc(files, func(a, b securitylog.File) int {
		return cmp.Or(securitylog.LowFirst.Compare(a, b),
			cmp.Compare(boolRank(a.Packed), boolRank(b.Packed)),
			cmp.Compare(boolRank(a.Dir != live), boolRank(b.Dir != live)))
	})
	listed := make([]securitylog.File, 0, len(files))
	var hidden, copies []securitylog.File
	for _, f := range files {
		plain := f.Plain()
		drop := false
		for i := len(listed) - 1; i >= 0 && listed[i].Plain() == plain; i-- {
			same, err := compare(listed[i], f)
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return Listing{}, err
			}
			// One of a folder's two forms that cannot be read is taken for the
			// unfinished copy of the other.
			if same || err != nil && listed[i].Dir == f.Dir {
				drop = true
				if err != nil {
					hidden = append(hidden, f)
				} else {
					copies = append(copies, f)
				}
				break
			}
		}
		if !drop {
			listed = append(listed, f)
		}
	}
	return Listing{Files: listed, Hidden: hidden, Unlisted: unlisted, Copies: copies}, nil
}

// scanArchive lists the archived files in the folder that archive opens.
func scanArchive(archive folder, active string) (files []securitylog.File, err error) {
	root, err := archive()
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	files, err = securitylog.ScanIn(root, active)
	for i := range files {
		files[i].Archived = true
	}
	return files, err
}

// startFiles lists the rotated files at a start and the history the start
// reconciliation reads. An archive folder that is there and cannot be listed
// leaves no history: an archived file may hold the outcome of an admission in
// a live one, while the active file follows every rotated file. So does one that
// is not the log's own, and an unproven file leaves only the history after it. A
// folder that does not exist does not when the log names no archive yet, as at
// the first start, which makes it.
func startFiles(active, archive string) (files, history []securitylog.File, err error) {
	var found Listing
	if archive == "" {
		found, err = ListFiles(active, "")
	} else {
		found, err = listOwn(active, archiveOf(active, archive), listWhole)
		found = proven(context.Background(), found)
	}
	if err != nil {
		return nil, nil, err
	}
	for _, f := range found.Hidden {
		slog.Warn("two security log files share one name and this one is damaged or cannot be read: searches leave it out", "file", f.Path())
	}
	history = slices.Clone(found.Files)
	for _, lost := range found.Unproven {
		slog.Error("a damaged security log file and the archived one of its name may differ: the start reconciliation reads the files after it only", "file", lost.Path())
		history = slices.DeleteFunc(history, func(f securitylog.File) bool { return securitylog.LowFirst.Compare(f, lost) <= 0 })
	}
	// ENOTDIR (a file in the path) is an error although Windows also reports it as ErrNotExist.
	if found.Unlisted != nil && (!errors.Is(found.Unlisted, fs.ErrNotExist) || errors.Is(found.Unlisted, syscall.ENOTDIR)) {
		slog.Error("audit archive folder not listed: the start reconciliation reads the active file only", "archive", archive, "error", found.Unlisted)
		history = nil
	}
	return found.Files, history, nil
}

// resolveFolder is dir with every link resolved, so a path joined to it names the file that os.Stat of dir names.
func resolveFolder(dir string) (string, error) {
	return filepath.EvalSymlinks(dir)
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Tombstones lists the plain names of files evicted while an older file
// remained; readers report them as evicted rather than missing.
func Tombstones(active string) (map[string]bool, error) {
	entries, err := os.ReadDir(filepath.Dir(active))
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, entry := range entries {
		if plain, found := strings.CutSuffix(entry.Name(), evictedSuffix); found {
			names[plain] = true
		}
	}
	return names, nil
}

// nameTime is at as a rotated name holds it, to the millisecond.
func nameTime(at time.Time) time.Time { return at.UTC().Truncate(time.Millisecond) }

// Mark is the time in the newest rotated name, or that of the start before the
// first rotation. A record committed later goes to a file whose name holds a
// later time, whatever the clock does meanwhile.
func (a *AuditLog) Mark() time.Time {
	a.turn.Lock()
	defer a.turn.Unlock()
	return a.lastName
}

// freeName is the name a file rotated at at gets: later than the last name
// used, and a millisecond later for each name taken in the log or archive
// folder, plain or compressed, so a name never repeats and an eviction
// record never names two files.
func (a *AuditLog) freeName(at time.Time) (string, error) {
	at = nameTime(at)
	if !at.After(a.lastName) {
		at = a.lastName.Add(time.Millisecond)
	}
	dirs := []string{filepath.Dir(a.path)}
	if a.archive != nil {
		dirs = append(dirs, a.archive.dir)
	}
	for {
		name := securitylog.RotatedName(a.path, at)
		taken, err := anyExists(dirs, filepath.Base(name), filepath.Base(name)+securitylog.PackedSuffix)
		if err != nil {
			return "", err
		}
		if !taken {
			a.lastName = at
			return name, nil
		}
		at = at.Add(time.Millisecond)
	}
}

// anyExists reports whether any of names exists in any of dirs. A folder
// after the first that this user cannot search holds none of names.
func anyExists(dirs []string, names ...string) (bool, error) {
	for i, dir := range dirs {
		for _, name := range names {
			_, err := os.Lstat(filepath.Join(dir, name))
			if err == nil {
				return true, nil
			}
			// An archive folder this user cannot search, or whose path does not resolve (a link loop), hides its names; vacant keeps a different file there.
			if i > 0 && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
				break
			}
			// A folder that is missing, or is a file, holds no such name.
			if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
				return false, err
			}
		}
	}
	return false, nil
}
