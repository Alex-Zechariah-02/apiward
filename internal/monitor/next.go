// Where a stopped search goes on: finding a cursor's file again, and naming
// the files that went, as files can go while a search runs and after it.

package monitor

import (
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// cursor is a cursor to offset in f for the rest of the search.
func (r *Result) cursor(f securitylog.File, offset int64) *Cursor {
	return &Cursor{File: f.Name, Offset: offset, Archived: f.Archived, Gap: r.Gap || len(r.Missing) > 0}
}

// unread is a cursor to all of files[at], a rotated file. Its first record is
// read only when another file shares its name.
func (r *Result) unread(files []securitylog.File, at int, open opener) (*Cursor, error) {
	next := r.cursor(files[at], -1)
	if !shared(files, at) {
		return next, nil
	}
	head, err := firstRecord(files[at], open)
	next.First = head.ID
	return next, err
}

// unproven reports whether c names a rotated file by its name alone.
func (c Cursor) unproven() bool { return c.Offset < 0 && c.First == "" }

// miss names a file that is gone.
func (r *Result) miss(name string) {
	if !slices.Contains(r.Missing, name) {
		r.Missing = append(r.Missing, name)
	}
}

// away reports whether the archive folder may hold files that s lacks: it
// cannot be listed, or it is not the one that the log uses.
func away(s audit.Snapshot) bool { return s.Unlisted != nil }

// gap names the file rotated before files[at] missing: head is that file's
// first record, and the file it names is in neither folder, under either name,
// without a tombstone that says it was evicted. The predecessor of the oldest
// file is not checked, as the oldest files are evicted or moved away by an
// operator, unless the archive folder cannot be listed: that predecessor,
// evicted or not, then stands for the files there.
func (r *Result) gap(s audit.Snapshot, files []securitylog.File, at int, head headRecord) {
	name, oldest := head.previous(), at == len(files)-1
	if name == "" || slices.ContainsFunc(files, func(f securitylog.File) bool { return f.Plain() == name }) {
		return
	}
	if oldest && away(s) || !oldest && !s.Evicted[name] {
		r.miss(name)
	}
}

// lose names f missing, which was listed before s and could not be opened,
// unless the log evicted it: a tombstone says so, or f is no newer than the
// newest file evicted and every file older than f has gone too. One that s
// still lists is missing; the place of one that shared its name proves nothing.
func (w *walk) lose(s audit.Snapshot, f securitylog.File, r *Result) {
	_, paired := w.ids[f.Path()]
	kept := slices.ContainsFunc(s.Files, func(other securitylog.File) bool {
		return other.Path() == f.Path() && !paired || securitylog.LowFirst.Compare(other, f) < 0
	})
	newest, known := securitylog.Parse(s.Newest, s.Path)
	evicted := s.Evicted[f.Plain()] || known && !kept && securitylog.LowFirst.Compare(f, newest) <= 0
	if away(s) || !evicted {
		r.miss(f.Plain())
	}
}

// locate finds the file of c among files, the entries of s. The file that was
// active may have rotated since: it is then the oldest one newer than c.Prior,
// and its first record proves it.
func locate(s audit.Snapshot, files []securitylog.File, c Cursor, open opener) (int, error) {
	if c.File != filepath.Base(s.Path) {
		return named(files, c, open)
	}
	if s.Active != nil {
		head, err := readHead(s.Active)
		if err != nil || head.ID == c.First {
			return 0, err
		}
	}
	at := successor(s, files, c.Prior)
	if at < 0 {
		return 0, ErrCursorGone
	}
	head, err := firstRecord(files[at], open)
	if errors.Is(err, fs.ErrNotExist) || err == nil && head.ID != c.First {
		return 0, ErrCursorGone
	}
	return at, err
}

// named finds the rotated file that c names. The archiver may have moved or
// packed it since, which keeps its plain name; two different files can share
// one, so the file at the cursor's own place comes first, and the first record
// decides.
func named(files []securitylog.File, c Cursor, open opener) (int, error) {
	var places []int
	plain := strings.TrimSuffix(c.File, securitylog.PackedSuffix)
	for at, f := range files {
		switch {
		case c.at(f):
			places = slices.Insert(places, 0, at)
		case f.Plain() == plain:
			places = append(places, at)
		}
	}
	for _, at := range places {
		if c.unproven() {
			return at, nil
		}
		head, err := firstRecord(files[at], open)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return 0, err
		}
		if err == nil && head.ID == c.First {
			return at, nil
		}
	}
	return 0, ErrCursorGone
}

// at reports whether f is where c found its rotated file.
func (c Cursor) at(f securitylog.File) bool { return f.Name == c.File && f.Archived == c.Archived }

// successor is the oldest rotated file newer than the one named prior, or the
// oldest of all when prior names none; -1 when there is none.
func successor(s audit.Snapshot, files []securitylog.File, prior string) int {
	last, known := securitylog.Parse(prior, s.Path)
	for i, f := range slices.Backward(files) {
		if f.Name != filepath.Base(s.Path) && (!known || securitylog.LowFirst.Compare(f, last) > 0) {
			return i
		}
	}
	return -1
}

func firstRecord(f securitylog.File, open opener) (head headRecord, err error) {
	file, err := open(f)
	if err != nil {
		return headRecord{}, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	return readHead(file)
}

// renew checks result.Next against the files of this moment, after the scan.
// On an error, Next is as it was. A rotated file still in its place is not read
// again: the next page proves it.
func (w *walk) renew(result *Result) error {
	return w.again(result, func(s audit.Snapshot) error {
		files := entries(s)
		if slices.ContainsFunc(s.Files, result.Next.at) {
			return nil
		}
		open := func(f securitylog.File) (audit.LogReader, error) { return w.open(f.Path()) }
		_, err := locate(s, files, *result.Next, open)
		if errors.Is(err, ErrCursorGone) {
			err = w.advance(s, files, open, result)
		}
		return err
	})
}

// advance moves result.Next, whose file is gone from files, to the newest older
// file left, or to nothing, and names the files gone missing.
func (w *walk) advance(s audit.Snapshot, files []securitylog.File, open opener, result *Result) error {
	if away(s) {
		return nil // the file may be in the archive folder
	}
	if stopped := w.files[w.at]; !w.active(stopped) {
		w.lose(s, stopped, result)
	} else if err := result.replaced(s, files, open); err != nil {
		return err
	}
	for _, f := range w.files[w.at+1:] {
		left, err := w.find(files, f)
		if err != nil {
			return err
		}
		if left >= 0 {
			next, err := result.unread(files, left, open)
			if err == nil {
				result.Next = next
			}
			return err
		}
		w.lose(s, f, result)
	}
	result.Next = nil
	return nil
}

// replaced names the file missing that was active when the search stopped in
// it: the first record of the file after it holds its rotated name.
func (r *Result) replaced(s audit.Snapshot, files []securitylog.File, open opener) error {
	if s.Active == nil {
		r.miss(filepath.Base(s.Path))
		return nil
	}
	at := successor(s, files, r.Next.Prior)
	if at < 0 {
		head, err := readHead(s.Active)
		if err == nil {
			r.gap(s, files, 0, head)
		}
		return err
	}
	head, err := firstRecord(files[at], open)
	if err == nil {
		r.gap(s, files, at, head)
	}
	return err
}
