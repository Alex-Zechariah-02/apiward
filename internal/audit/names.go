// Rotated audit file names: <name>-<UTC time>.<ext>, the time to the
// millisecond (the scheme of Go's lumberjack writer), so a name never
// repeats after files are moved away and names sort by age. A compressed
// file adds ".gz"; files named <name>.<n> by earlier versions are still
// listed, older than any other. A rotated file lives in the active file's
// folder until the archiver moves it to the archive folder.

package audit

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// rotatedLayout is the time in a rotated file's name; it holds no colon,
// which Windows refuses in file names.
const rotatedLayout = "2006-01-02T15-04-05.000"

// packedSuffix marks a gzip-compressed file; evictedSuffix an empty
// tombstone naming a file evicted while older files remained; reserveSuffix
// ends both reserve files' names.
const (
	packedSuffix  = ".gz"
	evictedSuffix = ".evicted"
	reserveSuffix = ".reserve"
)

// CheckName refuses an active file name ending as the log's own files do: a
// compressed file's suffix hides rotated files from the listing and makes the
// active file read as gzip; a tombstone's or reserve's makes it read as one.
func CheckName(active string) error {
	for _, suffix := range []string{packedSuffix, evictedSuffix, reserveSuffix} {
		if strings.HasSuffix(filepath.Base(active), suffix) {
			return fmt.Errorf("the file name must not end with %q", suffix)
		}
	}
	return nil
}

// RotatedFile is one rotated file of the log. Name is its stored base name;
// Plain is the name audit.rotated records, without ".gz". Number is set for
// a file an earlier version named <name>.<n>; Rotated for the others.
type RotatedFile struct {
	Name    string
	Dir     string
	Rotated time.Time
	Number  int
	Bytes   int64
	Packed  bool
	// Archived reports that the file was listed from the archive folder.
	Archived bool
}

// Path is the file's full path.
func (f RotatedFile) Path() string { return filepath.Join(f.Dir, f.Name) }

// Plain is the file's name before compression.
func (f RotatedFile) Plain() string { return strings.TrimSuffix(f.Name, packedSuffix) }

// rotatedName is the path a file rotated at at gets.
func rotatedName(active string, at time.Time) string {
	dir, base := filepath.Split(active)
	ext := filepath.Ext(base)
	return filepath.Join(dir, strings.TrimSuffix(base, ext)+"-"+at.UTC().Format(rotatedLayout)+ext)
}

// RotatedFiles lists the rotated files of the active file in its folder and
// in archive ("" for none), oldest first, one entry per plain name: while a
// file is being compressed both copies exist, and the original is listed.
// Between copies in the same format, the live one takes precedence.
// An archive folder that cannot be listed adds nothing: the archiver's probe marks it unavailable.
func RotatedFiles(active, archive string) ([]RotatedFile, error) {
	found, err := listFiles(active, archive)
	if err != nil {
		return nil, err
	}
	return found.files, nil
}

// listing is the rotated files of a log, and unlisted, the error that kept
// an existing archive folder from being listed (its files are then missing).
type listing struct {
	files    []RotatedFile
	unlisted error
}

// listFiles is RotatedFiles that also reports an unlisted archive folder.
func listFiles(active, archive string) (listing, error) {
	live := filepath.Dir(active)
	files, err := listRotated(live, filepath.Base(active))
	if err != nil {
		return listing{}, err
	}
	var unlisted error
	if archive != "" {
		dir, err := resolveFolder(archive)
		if err == nil {
			var archived []RotatedFile
			archived, err = listRotated(dir, filepath.Base(active))
			if err == nil {
				for i := range archived {
					archived[i].Archived = true
				}
				files = append(files, archived...)
			}
		}
		// ENOTDIR (a file in the path) is unlisted although Windows also reports it as ErrNotExist.
		if err != nil && (!errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)) {
			unlisted = err
		}
	}
	slices.SortFunc(files, func(a, b RotatedFile) int {
		return cmp.Or(compareAge(a, b),
			cmp.Compare(boolRank(a.Packed), boolRank(b.Packed)),
			cmp.Compare(boolRank(a.Dir != live), boolRank(b.Dir != live)))
	})
	return listing{files: slices.CompactFunc(files, func(a, b RotatedFile) bool { return a.Plain() == b.Plain() }), unlisted: unlisted}, nil
}

// startFiles lists the rotated files at a start and the history the start
// reconciliation reads. An unlisted archive leaves no history: an archived
// file may hold the outcome of an admission in a live one, while the active
// file follows every rotated file.
func startFiles(active, archive string) (files, history []RotatedFile, err error) {
	found, err := listFiles(active, archive)
	if err != nil {
		return nil, nil, err
	}
	history = found.files
	if found.unlisted != nil {
		slog.Error("audit archive folder not listed: the start reconciliation reads the active file only", "archive", archive, "error", found.unlisted)
		history = nil
	}
	return found.files, history, nil
}

// resolveFolder is dir with every link resolved, so a path joined to it names the file that os.Stat of dir names.
func resolveFolder(dir string) (string, error) {
	return filepath.EvalSymlinks(dir)
}

// listRotated lists the rotated files of base found in dir.
func listRotated(dir, base string) ([]RotatedFile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	ext := filepath.Ext(base)
	var files []RotatedFile
	for _, entry := range entries {
		file, ok := parseRotated(entry.Name(), base, ext)
		// A directory or link named like a rotated file is not one: only
		// regular files are counted, packed or evicted.
		if !ok || !entry.Type().IsRegular() {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue // moved away while listed
		}
		if err != nil {
			return nil, err
		}
		file.Dir, file.Bytes = dir, info.Size()
		files = append(files, file)
	}
	return files, nil
}

// compareAge orders earlier-version files first, by number, then by time.
func compareAge(a, b RotatedFile) int {
	switch earlierA, earlierB := a.Number > 0, b.Number > 0; {
	case earlierA && earlierB:
		return cmp.Compare(a.Number, b.Number)
	case earlierA:
		return -1
	case earlierB:
		return 1
	}
	return a.Rotated.Compare(b.Rotated)
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// parseRotated reads name as a rotated file of base: <stem><time><ext> or
// the earlier <base>.<n>, either with ".gz".
func parseRotated(name, base, ext string) (RotatedFile, bool) {
	plain, packed := strings.CutSuffix(name, packedSuffix)
	file := RotatedFile{Name: name, Packed: packed}
	if suffix, found := strings.CutPrefix(plain, base+"."); found {
		if n, err := strconv.Atoi(suffix); err == nil && n >= 1 && strconv.Itoa(n) == suffix {
			file.Number = n
			return file, true
		}
	}
	stem := strings.TrimSuffix(base, ext) + "-"
	middle, found := strings.CutPrefix(plain, stem)
	if !found || !strings.HasSuffix(middle, ext) {
		return RotatedFile{}, false
	}
	at, err := time.Parse(rotatedLayout, strings.TrimSuffix(middle, ext))
	if err != nil {
		return RotatedFile{}, false
	}
	file.Rotated = at
	return file, true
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

// freeName is the name a file rotated at at gets: later than the last name
// used, and a millisecond later for each name taken in the log or archive
// folder, plain or compressed, so a name never repeats and an eviction
// record never names two files.
func (a *AuditLog) freeName(at time.Time) (string, error) {
	if !at.After(a.lastName) {
		at = a.lastName.Add(time.Millisecond)
	}
	dirs := []string{filepath.Dir(a.path)}
	if a.archive != nil {
		dirs = append(dirs, a.archive.dir)
	}
	for {
		name := rotatedName(a.path, at)
		taken, err := anyExists(dirs, filepath.Base(name), filepath.Base(name)+packedSuffix)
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
