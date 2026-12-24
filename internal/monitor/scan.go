// Security log file scanning: reading records backward from a cursor's place.

package monitor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

var ErrCursorGone = errors.New("the file the search stopped in is no longer present")

// errRecord is a complete record that does not decode or has no time.
var errRecord = errors.New("the security log holds a damaged record")

// Search reads the files, by path, newest first from start, at most
// scan bytes, until limit records match. Only the final record of each
// request (request.rejected, request.forwarded or request.outcome_unknown)
// is read, as the live views do. A line still being written at the end of
// the active file is skipped.
// The search stops with ctx's error when ctx ends, such as when the client
// that asked has gone.
func Search(ctx context.Context, files []string, start *Cursor, query Query, limit int, scan int64) (Result, error) {
	result := Result{Items: []RequestView{}, Searched: []string{}, Missing: []string{}}
	index, offset := 0, int64(-1) // -1 reads a file from its end
	var file audit.LogReader
	if start != nil {
		var err error
		file, index, err = openCursor(files, *start, &result)
		if err != nil {
			return result, err
		}
		offset = start.Offset
	}
	budget := scan
	for ; index < len(files); index, offset = index+1, -1 {
		path, name := files[index], filepath.Base(files[index])
		if file == nil {
			var err error
			file, err = audit.OpenLog(path)
			if errors.Is(err, os.ErrNotExist) {
				result.Missing = append(result.Missing, name)
				continue // archived since it was listed
			}
			if err != nil {
				return result, err
			}
		}
		if budget <= 0 {
			head, err := readHead(file)
			err = errors.Join(err, file.Close())
			file = nil
			if err != nil {
				return result, err
			}
			result.Next = &Cursor{File: name, First: head.ID, Offset: offset}
			return result, nil
		}
		done, err := scanLogFile(ctx, file, name, offset, query, limit, &budget, &result)
		err = errors.Join(err, file.Close())
		file = nil
		result.Searched = append(result.Searched, name)
		if err != nil || done {
			return result, err
		}
	}
	return result, nil
}

func openCursor(files []string, start Cursor, result *Result) (audit.LogReader, int, error) {
	order := slices.Clone(files)
	if len(order) == 0 {
		return nil, 0, ErrCursorGone
	}
	if i := slices.IndexFunc(order, func(path string) bool { return filepath.Base(path) == start.File }); i > 0 {
		order[0], order[i] = order[i], order[0]
	}
	for _, path := range order {
		file, err := audit.OpenLog(path)
		if errors.Is(err, os.ErrNotExist) {
			result.Missing = append(result.Missing, filepath.Base(path))
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		head, err := readHead(file)
		if err == nil && head.ID == start.First {
			return file, slices.Index(files, path), nil
		}
		if err := errors.Join(err, file.Close()); err != nil {
			return nil, 0, err
		}
	}
	return nil, 0, ErrCursorGone
}

// scanLogFile searches one file backwards from end (-1: its logical
// size). It reports done when the search stops inside the file, with
// result.next set where it stopped.
func scanLogFile(ctx context.Context, file audit.LogReader, name string, end int64, query Query, limit int, budget *int64, result *Result) (bool, error) {
	head, err := readHead(file)
	if err != nil {
		return false, err
	}
	held := *budget
	stop, stopped, err := scanLinesBackward(ctx, file, end, 0, budget, func(line []byte, _ int64) bool {
		if view, ok := securityLogRecord(line, query, result); ok {
			result.Items = append(result.Items, view)
			return len(result.Items) >= limit
		}
		return false
	})
	result.Read += held - *budget
	if err != nil {
		return false, err
	}
	if stopped {
		result.Next = &Cursor{File: name, First: head.ID, Offset: stop}
	}
	return stopped, nil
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

var (
	rejectedKind  = []byte(`"kind":"` + audit.RequestRejected + `"`)
	forwardedKind = []byte(`"kind":"` + audit.RequestForwarded + `"`)
	unknownKind   = []byte(`"kind":"` + audit.RequestUnknown + `"`)
)

// securityLogRecord decodes a request's final record and applies the
// filters. A request record that cannot be decoded is counted, not hidden.
func securityLogRecord(line []byte, query Query, result *Result) (RequestView, bool) {
	if !bytes.Contains(line, rejectedKind) && !bytes.Contains(line, forwardedKind) && !bytes.Contains(line, unknownKind) {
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
