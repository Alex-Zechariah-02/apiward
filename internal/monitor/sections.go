// What a search reads beside the batches of a file to judge them: the startup
// sections of the file and the newer ones, which say what a recovery took out of
// the log, and the end of the older file, which the first batch goes on from.
// These reads count against the page.

package monitor

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"slices"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// errBudget ends a read once the page has read its bytes.
var errBudget = errors.New("the budget of the page is used up")

// metered takes what it reads out of the budget left.
type metered struct {
	io.ReaderAt
	left *int64
}

func (m metered) ReadAt(p []byte, off int64) (int, error) {
	n, err := m.ReaderAt.ReadAt(p[:min(int64(len(p)), *m.left)], off)
	*m.left -= int64(n)
	if err == nil && n < len(p) {
		err = errBudget
	}
	return n, err
}

// synced is the active file up to the end of its synced content.
type synced struct {
	audit.LogReader
	end int64
}

// End comes before the synced end when another program has cut the file.
func (s synced) End() (int64, error) {
	end, err := s.LogReader.End()
	return min(end, s.end), err
}

func (s synced) ReadAt(p []byte, off int64) (int, error) {
	return io.NewSectionReader(s.LogReader, 0, s.end).ReadAt(p, off)
}

// list is snapshot with the active file up to what was synced.
func (w *walk) list(read func(audit.Snapshot) error) error {
	return w.snapshot(func(s audit.Snapshot) error {
		if s.Active != nil {
			s.Active = synced{s.Active, s.Synced}
		}
		return read(s)
	})
}

// windows reads the batches of the open file, size bytes long, after before.
func (w *walk) windows(size int64, before audit.Link, budget *int64) *audit.BatchWindows {
	return audit.NewBatchWindows(metered{w.file, budget}, w.files[w.at].Plain(), size, before, w.known)
}

// skip leaves out what the budget of a whole page cannot judge, so that every
// page gets on. It reports false once this page has read something else: the next
// one has more room then.
func (w *walk) skip(result *Result) bool {
	if w.passed {
		return false
	}
	result.Gap, w.passed = true, true
	return true
}

// newer takes in the startup sections of the files after the one at w.at, up to
// the first that no newer one can matter for.
func (w *walk) newer(ctx context.Context, budget *int64, result *Result) (err error) {
	from := w.at
	for more := true; more && from > 0; {
		if w.at-from == maxFiles {
			result.Gap = true
			break
		}
		from--
		w.known = audit.NewExclusions(w.log.Path)
		if more, err = w.section(ctx, w.files[from], budget, result); err != nil {
			return err
		}
	}
	// A recovery can take out the section of an older file: the newest comes first.
	for at := from + 1; at < w.at; at++ {
		if _, err := w.section(ctx, w.files[at], budget, result); err != nil {
			return err
		}
	}
	return nil
}

// section takes in the startup section of f, a file newer than the open one.
func (w *walk) section(ctx context.Context, f securitylog.File, budget *int64, result *Result) (more bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	file := w.file // the active one is still open
	if !w.active(f) {
		file, err = w.acquire(f, result)
		if result.gone(f, err) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		defer func() { err = errors.Join(err, file.Close()) }()
	}
	size, err := file.End()
	if err != nil {
		return false, err
	}
	return w.startup(file, f, size, budget)
}

// startup takes in the startup section of file, which is f, as far as the budget
// goes. more reports that it can go on in the next newer file.
func (w *walk) startup(file audit.LogReader, f securitylog.File, size int64, budget *int64) (more bool, err error) {
	more, err = w.known.Startup(io.NewSectionReader(metered{file, budget}, 0, size), f.Plain())
	if errors.Is(err, errBudget) {
		return false, nil // nothing is left to read a batch with
	}
	return more, err
}

// link is what the file before the open one leaves for first, its first batch. That
// file has another name: two files of one name are copies of one time.
func (w *walk) link(first *audit.Batch, budget *int64, result *Result) (link audit.Link, err error) {
	at := w.at + 1
	for at < len(w.files) && w.files[at].Plain() == w.files[w.at].Plain() {
		at++
	}
	if at == len(w.files) || len(first.Lines) == 0 {
		return link, nil
	}
	file, err := w.acquire(w.files[at], result)
	if errors.Is(err, securitylog.ErrAway) || errors.Is(err, fs.ErrNotExist) {
		return link, nil // the scan reports it when it gets there
	}
	if err != nil {
		return link, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	size, err := file.End()
	if err != nil {
		return link, err
	}
	link, _, err = audit.NewBatchWindows(metered{file, budget}, w.files[at].Plain(), size, audit.Link{}, w.known).Link()
	return link.To(&first.Lines[0], w.has(batchHead(first).previous())), err
}

// has reports whether the log has a file of the plain name name.
func (w *walk) has(name string) bool {
	return slices.ContainsFunc(w.files, func(f securitylog.File) bool { return f.Plain() == name })
}

// contradicted marks a gap when a recovery record does not fit the files of the log.
func (w *walk) contradicted(result *Result) {
	w.known.Absent(func(name string) bool {
		return w.log.Evicted[name] || w.has(name)
	})
	result.Gap = result.Gap || len(w.known.Conflicts()) > 0
}
