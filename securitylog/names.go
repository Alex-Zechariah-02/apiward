// Rotated file names of a security log and their listing: <stem>-<UTC
// time><ext>, the time to the millisecond, with ".gz" once packed, and the
// <name>.<n> names of earlier versions, which sort older than any other in
// the order each log keeps. Both APIWard's audit log and Fetch's guard log
// name and list their rotated files through these functions.

package securitylog

import (
	"cmp"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// rotatedLayout is the time in a rotated file's name; it holds no colon,
// which Windows refuses in file names.
const rotatedLayout = "2006-01-02T15-04-05.000"

// PackedSuffix ends the name of a gzip-packed file.
const PackedSuffix = ".gz"

// File is one rotated file of a log. Number is set for a file an earlier
// version named <name>.<n>, Rotated for the others. Archived reports that
// the file was listed from the archive folder.
type File struct {
	Name     string
	Dir      string
	Rotated  time.Time
	Number   int
	Bytes    int64
	Packed   bool
	Archived bool
}

func (f File) Path() string { return filepath.Join(f.Dir, f.Name) }

// Plain is the file's name before packing.
func (f File) Plain() string { return strings.TrimSuffix(f.Name, PackedSuffix) }

// RotatedName is the path that the active file gets when it rotates at at.
func RotatedName(active string, at time.Time) string {
	dir, base := filepath.Split(active)
	ext := filepath.Ext(base)
	return filepath.Join(dir, strings.TrimSuffix(base, ext)+"-"+at.UTC().Format(rotatedLayout)+ext)
}

// Scan lists the rotated files of the active file that dir holds, unsorted.
// It lists regular files only, since opening a FIFO named like one blocks
// its reader, and skips a file moved away while it is listed.
func Scan(dir, active string) ([]File, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	return rotatedAmong(entries, dir, active)
}

// ScanIn is Scan for the open folder root, also when another folder has taken its
// path.
func ScanIn(root *os.Root, active string) (files []File, err error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	return rotatedAmong(entries, root.Name(), active)
}

// rotatedAmong is Scan for the entries of dir.
func rotatedAmong(entries []fs.DirEntry, dir, active string) ([]File, error) {
	var files []File
	for _, entry := range entries {
		file, ok := Parse(entry.Name(), active)
		if !ok || !entry.Type().IsRegular() {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		file.Dir, file.Bytes = dir, info.Size()
		files = append(files, file)
	}
	return files, nil
}

// Parse reads name as a rotated file of the active file: <stem>-<time><ext>
// or the earlier <name>.<n>, either with ".gz". Dir and Bytes stay unset.
func Parse(name, active string) (File, bool) {
	base := filepath.Base(active)
	plain, packed := strings.CutSuffix(name, PackedSuffix)
	file := File{Name: name, Packed: packed}
	if suffix, found := strings.CutPrefix(plain, base+"."); found {
		n, err := strconv.Atoi(suffix)
		if err != nil || n < 1 || strconv.Itoa(n) != suffix {
			return File{}, false
		}
		file.Number = n
		return file, true
	}
	ext := filepath.Ext(base)
	middle, found := strings.CutPrefix(plain, strings.TrimSuffix(base, ext)+"-")
	if !found || !strings.HasSuffix(middle, ext) {
		return File{}, false
	}
	at, err := time.Parse(rotatedLayout, strings.TrimSuffix(middle, ext))
	if err != nil {
		return File{}, false
	}
	file.Rotated = at
	return file, true
}

// Order is how a log ages the <name>.<n> files of its earlier versions.
type Order uint8

const (
	// LowFirst ages a lower number as older: APIWard appended a rising number.
	LowFirst Order = iota + 1
	// HighFirst ages a higher number as older: Fetch shifted its files up.
	HighFirst
)

// Compare returns a negative number when a is older than b, a positive one
// when it is newer and 0 for the same age: earlier-version files come
// first, by number in o's direction, then the others by rotation time. It
// panics for an Order other than LowFirst or HighFirst, whatever the files.
func (o Order) Compare(a, b File) int {
	if o != LowFirst && o != HighFirst {
		panic("securitylog: an Order other than LowFirst or HighFirst")
	}
	switch earlierA, earlierB := a.Number > 0, b.Number > 0; {
	case earlierA && earlierB:
		return o.numbers(a.Number, b.Number)
	case earlierA:
		return -1
	case earlierB:
		return 1
	}
	return a.Rotated.Compare(b.Rotated)
}

// numbers compares two earlier-version numbers in o's direction.
func (o Order) numbers(a, b int) int {
	if o == HighFirst {
		return cmp.Compare(b, a)
	}
	return cmp.Compare(a, b)
}
