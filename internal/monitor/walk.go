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

// walk is where one search is in the log's files. At most one is open.
type walk struct {
	snapshot func(read func(audit.Snapshot) error) error
	open     func(path string) (audit.LogReader, error)
	log      audit.Snapshot
	files    []securitylog.File // newest first, the active one included
	at       int                // the file that the scan reads
	file     audit.LogReader    // that file while it is open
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
	if err := w.snapshot(func(s audit.Snapshot) error {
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
	offset := int64(-1) // -1 reads a file from its end
	if start != nil {
		offset, result.Gap = start.Offset, start.Gap
		w.at, err = locate(w.log, w.files, *start, func(f securitylog.File) (audit.LogReader, error) { return w.acquire(f, &result) })
		if err != nil {
			return result, err
		}
		if start.File == filepath.Base(w.log.Path) && !w.active(w.files[w.at]) {
			scan -= headBytes // locate read the head of a rotated file
		}
	}
	return result, w.scan(ctx, offset, query, limit, scan, &result)
}

// scan reads the files from w.at, the first one from offset.
func (w *walk) scan(ctx context.Context, offset int64, query Query, limit int, budget int64, result *Result) error {
	for first := w.at; w.at < len(w.files); w.at++ {
		if w.at > first && ctx.Err() != nil {
			return ctx.Err()
		}
		if budget <= 0 || w.at-first == maxFiles {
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
		end, err := scanLogFile(ctx, w.file, offset, query, limit, &budget, result)
		if err != nil {
			return err
		}
		if end.stopped {
			return w.stop(end.offset, result)
		}
		result.gap(w.log, w.files, w.at, end.head)
		offset = -1
	}
	return nil
}

// enter opens the file at w.at and closes the one before it. It reports false
// when the log no longer has the file.
func (w *walk) enter(result *Result) (bool, error) {
	f := w.files[w.at]
	if w.active(f) {
		return true, nil
	}
	if err := w.leave(); err != nil {
		return false, err
	}
	file, err := w.acquire(f, result)
	if errors.Is(err, fs.ErrNotExist) {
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
	file, err := w.open(f.Path())
	if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
		return file, err
	}
	listing := w.again(result, func(s audit.Snapshot) error {
		err = fs.ErrNotExist
		for _, moved := range s.Files {
			if moved.Path() == f.Path() || moved.Plain() == f.Plain() && !slices.ContainsFunc(w.files, func(r securitylog.File) bool { return r.Path() == moved.Path() }) {
				file, err = w.open(moved.Path())
				break
			}
		}
		if errors.Is(err, fs.ErrNotExist) {
			result.lose(s, f)
		}
		return nil
	})
	if listing != nil {
		return nil, errors.Join(listing, closeOpen(file))
	}
	return file, err
}

func closeOpen(file audit.LogReader) error {
	if file == nil {
		return nil
	}
	return file.Close()
}

// again reads the log's files of this moment.
func (w *walk) again(result *Result, read func(audit.Snapshot) error) error {
	return w.snapshot(func(s audit.Snapshot) (err error) {
		if s.Active != nil {
			defer func() { err = errors.Join(err, s.Active.Close()) }()
		}
		result.Unlisted = result.Unlisted || away(s)
		return read(s)
	})
}

// stop sets the cursor to offset in the file at w.at, which stays unread when
// the scan has not reached it. The active file is open and gives its identity
// now, as it can be listed before its first record.
func (w *walk) stop(offset int64, result *Result) error {
	f := w.files[w.at]
	next := result.cursor(f, offset)
	if w.active(f) {
		head, err := readHead(w.file)
		if err != nil {
			return err
		}
		next.First = head.ID
		if n := len(w.log.Files); n > 0 {
			next.Prior = w.log.Files[n-1].Plain()
		} else if _, ok := securitylog.Parse(head.previous(), w.log.Path); ok {
			next.Prior = head.previous()
		}
	}
	result.Next = next
	return nil
}
