// Different files that share one plain name. Each can move, be packed or go
// while a search runs, and take the place of the other, so the ID of its first
// record tells which one it is, never its place.

package monitor

import (
	"cmp"
	"errors"
	"io/fs"
	"slices"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// identity is the ID of a file's first record, or why it could not be read.
type identity struct {
	id  string
	err error
}

// identify reads the identity of each of the walk's files that shares its name
// with another, and puts such files in the order of their IDs, which every page
// of a search keeps. It returns how many it read. The scan meets the error of a file
// that could not be read when it gets there.
func (w *walk) identify() (read int64) {
	w.ids = map[string]identity{}
	for at, f := range w.files {
		if !shared(w.files, at) {
			continue
		}
		read++
		head, err := firstRecord(f, func(f securitylog.File) (audit.LogReader, error) { return w.open(f.Path()) })
		w.ids[f.Path()] = identity{id: head.ID, err: err}
	}
	for from := 0; read > 0 && from < len(w.files); {
		to := from + 1
		for to < len(w.files) && w.files[to].Plain() == w.files[from].Plain() {
			to++
		}
		slices.SortStableFunc(w.files[from:to], func(a, b securitylog.File) int { return cmp.Compare(w.ids[a.Path()].id, w.ids[b.Path()].id) })
		from = to
	}
	return read
}

// shared reports whether another of files has the plain name of files[at]; a
// listing keeps such files together.
func shared(files []securitylog.File, at int) bool {
	name := files[at].Plain()
	return at > 0 && files[at-1].Plain() == name || at+1 < len(files) && files[at+1].Plain() == name
}

// openFile opens the file at path when it is f, a file of the first listing.
// Another file in its place gives fs.ErrNotExist.
func (w *walk) openFile(f securitylog.File, path string) (audit.LogReader, error) {
	known, paired := w.ids[f.Path()]
	if known.err != nil {
		return nil, known.err
	}
	file, err := w.open(path)
	if err != nil || !paired {
		return file, err
	}
	head, err := readHead(file)
	if err == nil && head.ID != known.id {
		err = fs.ErrNotExist
	}
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

// find is the place of f, a file of the first listing, in files, a later one, or
// -1. Only a file that shared its name is opened to tell.
func (w *walk) find(files []securitylog.File, f securitylog.File) (int, error) {
	_, paired := w.ids[f.Path()]
	for at, moved := range files {
		if moved.Plain() != f.Plain() {
			continue
		}
		if !paired {
			return at, nil
		}
		file, err := w.openFile(f, moved.Path())
		if err == nil {
			return at, file.Close()
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return -1, err
		}
	}
	return -1, nil
}
