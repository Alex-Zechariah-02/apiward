// Security log file scanning: reading records backward from a cursor's place.

package monitor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

var ErrCursorGone = errors.New("the file the search stopped in is no longer present")

// errRecord is a complete record that does not decode or has no time.
var errRecord = errors.New("the security log holds a damaged record")

// search scans files, newest first, the first of them from start's offset.
func search(ctx context.Context, h *held, start *Cursor, query Query, limit int, scan int64) (Result, error) {
	result := Result{Items: []RequestView{}, Searched: []string{}, Missing: []string{}}
	offset := int64(-1) // -1 reads a file from its end
	if start != nil {
		offset = start.Offset
	}
	budget := scan
	for i := range h.files {
		f := h.take(i)
		if f.err != nil {
			return result, f.err
		}
		if budget <= 0 || f.next {
			err := f.stopAt(offset, &result)
			return result, err
		}
		done, err := scanLogFile(ctx, f, offset, query, limit, &budget, &result)
		result.Searched = append(result.Searched, filepath.Base(f.path))
		if err != nil || done {
			return result, err
		}
		offset = -1
	}
	return result, nil
}

// scanLogFile searches one file backwards from end (-1: its logical
// size). It reports done when the search stops inside the file, with
// result.next set where it stopped.
func scanLogFile(ctx context.Context, f logFile, end int64, query Query, limit int, budget *int64, result *Result) (bool, error) {
	stop, stopped, err := scanLinesBackward(ctx, f.file, end, 0, budget, func(line []byte, _ int64) bool {
		if view, ok := securityLogRecord(line, query, result); ok {
			result.Items = append(result.Items, view)
			return len(result.Items) >= limit
		}
		return false
	})
	if err != nil {
		return false, err
	}
	if stopped {
		return true, f.stopAt(stop, result)
	}
	return false, nil
}

// stopAt sets the cursor for the rest of the search. A file held before its
// first record, as the active one can be, gives its identity now.
func (f logFile) stopAt(offset int64, result *Result) error {
	if f.id == "" && f.file != nil {
		head, err := readHead(f.file)
		if err != nil {
			return err
		}
		f.id = head.ID
	}
	result.Next = &Cursor{File: filepath.Base(f.path), First: f.id, Offset: offset}
	return nil
}

// scanLinesBackward calls visit for each complete line of a file, newest
// first, from end (-1: its logical end, audit.End) down to floor, a line
// start, reading at most *budget bytes in windows of one reused buffer. visit
// returns true to stop; the line is valid only during visit. stop is where
// reading can resume: lines before it are unread. When the scan reaches
// floor, stop is the end it started from. A line still being written at the
// end of the file is skipped. It returns ctx's error once ctx ends.
func scanLinesBackward(ctx context.Context, file audit.LogReader, end, floor int64, budget *int64, visit func(line []byte, lineStart int64) bool) (stop int64, stopped bool, err error) {
	logical, err := file.End()
	if err != nil {
		return 0, false, err
	}
	// A cursor offset past the content names no line of this file.
	if end > logical {
		return 0, false, ErrCursorGone
	}
	if end < 0 {
		end = logical
	}
	start := end
	var buffer []byte
	for end > floor {
		if err := ctx.Err(); err != nil {
			return 0, false, err
		}
		if *budget <= 0 {
			return end, true, nil
		}
		size := min(end-floor, securityLogWindow, *budget)
		base := end - size
		if buffer == nil {
			buffer = make([]byte, size)
		}
		window := buffer[:size]
		n, err := file.ReadAt(window, base)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, false, err
		}
		if n < len(window) {
			return 0, false, io.ErrUnexpectedEOF
		}
		*budget -= size
		// Start at the first whole line; the part before it is read with
		// the next window. Records are at most maxRecordBytes, far smaller
		// than a window, so a window always holds a line break.
		if base > floor {
			cut := bytes.IndexByte(window, '\n')
			if cut < 0 {
				if size < min(end-floor, securityLogWindow) {
					return end, true, nil
				}
				return 0, false, errors.New("audit line longer than the read window")
			}
			window, base = window[cut+1:], base+int64(cut+1)
		}
		// Keep complete lines only.
		window = window[:bytes.LastIndexByte(window, '\n')+1]
		for len(window) > 0 {
			cut := bytes.LastIndexByte(window[:len(window)-1], '\n')
			line, lineStart := window[cut+1:len(window)-1], base+int64(cut+1)
			window = window[:cut+1]
			if visit(line, lineStart) {
				return lineStart, true, nil
			}
		}
		end = base
	}
	return start, false, nil
}

// finalKind reports whether line is a request's final record: refused,
// forwarded, of unknown outcome, or answered by the gateway itself.
func finalKind(line []byte) bool {
	for _, kind := range [...]string{audit.RequestForwarded, audit.RequestRejected, audit.RequestUnknown, audit.RequestPreflight} {
		if bytes.Contains(line, []byte(`"kind":"`+kind+`"`)) {
			return true
		}
	}
	return false
}

// securityLogRecord decodes a request's final record and applies the
// filters. A request record that cannot be decoded is counted, not hidden.
func securityLogRecord(line []byte, query Query, result *Result) (RequestView, bool) {
	if !finalKind(line) {
		return RequestView{}, false
	}
	if query.ref != "" && !bytes.Contains(line, []byte(query.ref)) {
		return RequestView{}, false
	}
	record, ok := decodeRecord(line)
	if !ok {
		result.Unreadable++
		return RequestView{}, false
	}
	view := View(record)
	return view, query.matches(view)
}

// RecentRecord finds the first complete record that starts at or after span
// bytes before the file's logical end (audit.End). It returns the bytes from
// that record to the end and the record's time; zero time when the file holds
// less than span or no complete record starts there, and errRecord when that
// record is damaged. Besides audit.End's search, it reads at most two records.
func RecentRecord(path string, span int64) (size int64, at time.Time, err error) {
	file, err := audit.OpenLog(path)
	if err != nil {
		return 0, time.Time{}, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	end, err := file.End()
	if err != nil || end < span {
		return 0, time.Time{}, err // a file just rotated in holds no span yet
	}
	// From the byte before the span: a record starts after a line break, so
	// one that starts exactly at the span's first byte counts.
	start := max(end-span-1, 0)
	section := io.NewSectionReader(file, start, end-start)
	// Room for the partial record skipped first and one whole record after.
	// Two records find the next start, so the read stays small whatever the file size.
	reader := bufio.NewReader(io.LimitReader(section, 2*(audit.MaxRecordBytes+1)))
	if end > span {
		skipped, err := reader.ReadBytes('\n')
		if err != nil {
			return 0, time.Time{}, ignoreEOF(err)
		}
		start += int64(len(skipped))
	}
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return 0, time.Time{}, ignoreEOF(err) // the line is still being written
	}
	var record headRecord
	if json.Unmarshal(line[:len(line)-1], &record) != nil || record.Time.IsZero() {
		return 0, time.Time{}, errRecord
	}
	return end - start, record.Time, nil
}

// ignoreEOF drops io.EOF, which means no complete line was found.
func ignoreEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}
