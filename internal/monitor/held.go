// The audit files one search reads: chosen and opened inside one snapshot of
// the log, so that a later move or eviction cannot take them from the scan.

package monitor

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// maxHeld bounds the files one search holds open: a quarter of the 1024 files
// a Linux process may open by default, as one search runs at a time and the
// rest serve connections.
const maxHeld = 256

// logFile is one audit file of a search: its first record's ID, and its open
// reader or the error the scan returns when it reaches the file. The scan does
// not read a next file: the search ends there with a cursor to it.
type logFile struct {
	path string
	id   string
	file audit.LogReader
	err  error
	next bool
}

// held is the files of one search while the log may ask for their space.
type held struct {
	mu      sync.Mutex
	files   []logFile
	listed  []securitylog.File // the log's rotated files when the search began
	at      int                // the file the scan reads
	pressed bool               // the files after at are closed
	err     error              // from closing them
}

// release closes every file the scan has not reached; take has closed those
// it left, so at most the file it reads keeps its disk space.
func (h *held) release() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pressed = true
	h.drop(h.files[min(h.at+1, len(h.files)):])
}

// take moves the scan to file i and closes the one it leaves. The scan reads
// the first file whatever the log asked, so every search goes on; at a later
// one it stops when released.
func (h *held) take(i int) logFile {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.drop(h.files[h.at:i])
	h.at = i
	f := h.files[i]
	f.next = f.next || h.pressed && i > 0
	return f
}

// drop closes files, part of h.files, for good; h.mu is held.
func (h *held) drop(files []logFile) {
	h.err = errors.Join(h.err, closeFiles(files))
	for i := range files {
		files[i].file = nil
	}
}

// closeFiles closes every open file of files.
func closeFiles(files []logFile) error {
	var err error
	for _, f := range files {
		if f.file != nil {
			err = errors.Join(err, f.file.Close())
		}
	}
	return err
}

// hold opens, newest first, the files that a search of scan bytes from start
// can reach and the one after them, which the next cursor names, at most
// maxHeld in all. It closes s.Active when that file is not among them. missing
// names the files of the log that are gone.
func hold(s audit.Snapshot, start *Cursor, scan int64) (files []logFile, missing []string, err error) {
	all, missing, err := identify(s)
	from := 0
	if err == nil && start != nil {
		from, err = locate(all, *start)
	}
	if s.Active != nil && (err != nil || from > 0) {
		err = errors.Join(err, s.Active.Close())
	}
	if err != nil {
		return nil, nil, err
	}
	for i := from; i < len(all); i++ {
		f := all[i]
		end, ok := f.open()
		f.next = len(files) == maxHeld-1 && i < len(all)-1
		files = append(files, f)
		if f.next || !ok || scan <= 0 {
			break
		}
		if i == from && start != nil && start.Offset >= 0 {
			end = min(end, start.Offset)
		}
		scan -= end
	}
	return files, missing, nil
}

// open opens f unless it is open and returns where its content ends. ok is
// false when f holds an error for the scan instead.
func (f *logFile) open() (end int64, ok bool) {
	if f.file == nil && f.err == nil {
		f.file, f.err = audit.OpenLog(f.path)
	}
	if f.file != nil && f.err == nil {
		end, f.err = f.file.End()
	}
	return end, f.err == nil
}

// identify reads the first record of every file of s, newest first. missing
// names the files that are gone: each file starts with an audit.rotated record
// naming the file rotated before it, and a named file in neither folder,
// under either name, is missing unless a tombstone says it was evicted. The
// predecessor of the oldest file is not checked, as the oldest files are
// evicted or moved away by an operator, unless the archive folder cannot be
// listed: that predecessor, evicted or not, then stands for the files there.
// A file an operator removed since it was listed is missing too. Any other
// failure to read a first record is returned, except the oldest file's, which
// the scan reports.
func identify(s audit.Snapshot) (files []logFile, missing []string, err error) {
	missing = []string{}
	listed := map[string]bool{}
	paths := []string{s.Path}
	for _, r := range slices.Backward(s.Files) {
		paths = append(paths, r.Path())
		listed[r.Plain()] = true
	}
	for i, path := range paths {
		head, err := headOf(s, i, path)
		oldest := i == len(paths)-1
		switch {
		case errors.Is(err, os.ErrNotExist):
			missing = append(missing, strings.TrimSuffix(filepath.Base(path), securitylog.PackedSuffix))
			continue
		case err != nil && (i == 0 || !oldest):
			return nil, nil, err
		}
		f := logFile{path: path, id: head.ID, err: err}
		if i == 0 {
			f.file = s.Active
		}
		files = append(files, f)
		if head.Kind != audit.KindRotated || head.File == "" || listed[head.File] {
			continue
		}
		if oldest && s.Unlisted != nil || !oldest && !s.Evicted[head.File] {
			missing = append(missing, head.File)
		}
	}
	return files, missing, nil
}

func headOf(s audit.Snapshot, i int, path string) (headRecord, error) {
	switch {
	case i > 0:
		return firstRecord(path)
	case s.Active == nil:
		return headRecord{}, os.ErrNotExist
	}
	return readHead(s.Active)
}

// locate finds the file start stopped in by its first record, the file of the
// same name first: damaged files can share an identity.
func locate(files []logFile, start Cursor) (int, error) {
	found := -1
	for i, f := range files {
		if f.err != nil {
			if found < 0 {
				return 0, f.err
			}
			continue
		}
		if f.id != start.First {
			continue
		}
		if filepath.Base(f.path) == start.File {
			return i, nil
		}
		if found < 0 {
			found = i
		}
	}
	if found < 0 {
		return 0, ErrCursorGone
	}
	return found, nil
}
