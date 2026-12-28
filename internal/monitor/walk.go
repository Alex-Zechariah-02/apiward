// The walk of one search over the log's files: listed in one snapshot, then
// opened one at a time, newest first, only when the scan reaches them. A file
// that has moved or gone by then is looked for in a second snapshot.

package monitor

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"slices"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// maxFiles bounds the files one search opens, as small files cost far more to
// open than the byte budget counts.
const maxFiles = 256

// opener opens a listed file.
type opener func(securitylog.File) (audit.LogReader, error)

// walk is where one search is in the log's files. At most one is open, and for a
// moment the older one that its first batch goes on from.
type walk struct {
	snapshot func(read func(audit.Snapshot) error) error
	open     opener
	log      audit.Snapshot
	files    []securitylog.File  // newest first, the active one included
	ids      map[string]identity // by path, of the files that share a name and of from
	from     string              // the path of the rotated file that the cursor names
	at       int                 // the file that the scan reads
	file     audit.LogReader     // that file while it is open
	last     int                 // the last file read to its start
	head     headRecord          // the first record of that one, if any
	known    *audit.Exclusions   // what the recoveries read so far took out of the log
	passed   bool                // the page has read, or left out, a part of the log
	event    audit.Event         // the record decoded last, to use its memory again
}

// entries lists the files of s newest first, the active one first when it is
// there.
func entries(s audit.Snapshot) []securitylog.File {
	files := make([]securitylog.File, 0, len(s.Files)+1)
	if s.Active != nil {
		files = append(files, securitylog.File{Name: filepath.Base(s.Path), Dir: filepath.Dir(s.Path)})
	}
	for _, f := range slices.Backward(s.Files) {
		files = append(files, f)
	}
	return files
}

// active reports whether f is the active file, whose name no rotated file has.
func (w *walk) active(f securitylog.File) bool { return f.Name == filepath.Base(w.log.Path) }

// search scans the files from start until limit requests match or scan bytes
// are read.
func (w *walk) search(ctx context.Context, start *Cursor, query Query, limit int, scan int64) (result Result, err error) {
	result = Result{Items: []RequestView{}, Searched: []string{}, Missing: []string{}}
	if err := w.list(func(s audit.Snapshot) error {
		w.log, w.file = s, s.Active
		return nil
	}); err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, w.leave()) }()
	w.files = entries(w.log)
	result.Unlisted = away(w.log)
	if w.log.Active == nil {
		result.miss(filepath.Base(w.log.Path))
	}
	for _, f := range w.log.Unproven {
		result.miss(f.Plain())
	}
	// A stop before a rotated file reads its head.
	spent := w.log.Compared + (w.identify()+1)*headBytes
	offset := int64(-1) // -1 reads a file from its end
	if start != nil {
		offset, result.Gap = start.Offset, start.Gap
		w.at, err = locate(w.log, w.files, *start, w.opener(&result))
		if err != nil {
			return result, err
		}
		if f := w.files[w.at]; !w.active(f) {
			// The scan opens the file again, so it proves it again.
			w.from, w.ids[f.Path()] = f.Path(), identity{id: start.First}
			spent += 2 * headBytes
		}
	}
	// At least one window stays, so that every page gets on.
	scan = max(scan-spent, min(scan, securityLogWindow))
	return result, w.scan(ctx, offset, query, limit, scan, &result)
}

// scan reads the files from w.at, the first one from offset.
func (w *walk) scan(ctx context.Context, offset int64, query Query, limit int, budget int64, result *Result) error {
	w.known = audit.NewExclusions(w.log.Path)
	if err := w.newer(ctx, &budget, result); err != nil {
		return err
	}
	for first := w.at; w.at < len(w.files); w.at++ {
		if w.at > first && ctx.Err() != nil {
			return ctx.Err()
		}
		if w.at > first && (budget <= 0 || w.at-first == maxFiles) {
			return w.stop(offset, result)
		}
		found, err := w.enter(result)
		if err != nil {
			return err
		}
		if !found {
			offset = -1
			continue
		}
		result.Searched = append(result.Searched, w.files[w.at].Name)
		end, err := w.scanFile(ctx, offset, query, limit, &budget, result)
		if err != nil {
			return err
		}
		w.contradicted(result)
		if end.stopped {
			return w.stop(end.offset, result)
		}
		result.gap(w.log, w.files, w.at, end.head)
		if end.head.ID != "" {
			w.last, w.head = w.at, end.head
		}
		offset = -1
	}
	return nil
}

// enter opens the file at w.at and closes the one before it. It reports false
// when the log no longer has the file, or its archive is away. The file that the
// cursor names must be there.
func (w *walk) enter(result *Result) (bool, error) {
	f := w.files[w.at]
	if w.active(f) {
		return true, nil
	}
	if err := w.leave(); err != nil {
		return false, err
	}
	file, err := w.acquire(f, result)
	if result.gone(f, err) {
		if f.Path() == w.from && !errors.Is(err, securitylog.ErrAway) {
			return false, ErrCursorGone
		}
		return false, nil
	}
	w.file = file
	return err == nil, err
}

// leave closes the open file.
func (w *walk) leave() error {
	if w.file == nil {
		return nil
	}
	file := w.file
	w.file = nil
	return file.Close()
}

// acquire opens f, or the file that the archiver has moved it to since it was
// listed: that one is opened inside the snapshot, before it can go too. Windows
// refuses to open a file that is just being deleted, so a refused file is
// opened again there, where no deletion runs. When the log has neither, the
// error is fs.ErrNotExist.
func (w *walk) acquire(f securitylog.File, result *Result) (audit.LogReader, error) {
	file, err := w.openFile(f, f)
	if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
		return file, err
	}
	listing := w.again(result, func(s audit.Snapshot) error {
		var at int
		if at, err = w.find(s.Files, f); err == nil && at < 0 {
			err = fs.ErrNotExist
		}
		if err == nil {
			file, err = w.openFile(f, s.Files[at])
		}
		if errors.Is(err, fs.ErrNotExist) {
			w.lose(s, f, result)
		}
		return nil
	})
	if listing != nil {
		return nil, errors.Join(listing, closeOpen(file))
	}
	return file, err
}

// opener is acquire for result.
func (w *walk) opener(result *Result) opener {
	return func(f securitylog.File) (audit.LogReader, error) { return w.acquire(f, result) }
}

func closeOpen(file audit.LogReader) error {
	if file == nil {
		return nil
	}
	return file.Close()
}

// again reads the log's files of this moment.
func (w *walk) again(result *Result, read func(audit.Snapshot) error) error {
	return w.list(func(s audit.Snapshot) (err error) {
		if s.Active != nil {
			defer func() { err = errors.Join(err, s.Active.Close()) }()
		}
		result.Unlisted = result.Unlisted || away(s)
		return read(s)
	})
}

// stop sets the cursor to offset in the file at w.at, or, when offset is -1, to
// the first file from there on that the log still has: the scan has not reached
// it. That takes one listing at most, however many files have gone. A file read in
// part is open and gives its identity now.
func (w *walk) stop(offset int64, result *Result) error {
	if offset < 0 {
		next, err := result.unread(w.files[w.at], func(f securitylog.File) (audit.LogReader, error) { return w.openFile(f, f) })
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
			if err := w.again(result, func(s audit.Snapshot) error {
				next, err = w.older(s, result)
				return nil
			}); err != nil {
				return err
			}
		}
		w.settle(next, err, result)
		return nil
	}
	f := w.files[w.at]
	read := rotatedHead
	if w.active(f) {
		read = readHead
	}
	head, err := read(w.file)
	if err != nil {
		return err
	}
	result.Next = w.inside(f, head, offset, result)
	return nil
}
