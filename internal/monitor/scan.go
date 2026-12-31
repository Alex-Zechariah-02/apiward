// Security log file scanning: reading the batches of a file backward from a
// cursor's place. The log's common reader judges each batch, and only the records
// of one that counts are shown.

package monitor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

var ErrCursorGone = errors.New("the file the search stopped in is no longer present")

// errRecord is a complete record that does not decode or has no time.
var errRecord = errors.New("the security log holds a damaged record")

// scanEnd is how the scan of one file ended: stopped inside it at offset, or at
// its start with the first record, if any.
type scanEnd struct {
	stopped bool
	offset  int64
	head    headRecord
}

// scanFile searches the open file backwards from end (-1: its logical size) until
// the page holds limit requests or has used up its budget.
func (w *walk) scanFile(ctx context.Context, end int64, query Query, limit int, budget *int64, result *Result) (scanned scanEnd, err error) {
	size, err := w.file.End()
	if err != nil {
		return scanned, err
	}
	// A cursor offset past the content names no record of this file.
	if end > size {
		return scanned, ErrCursorGone
	}
	if end < 0 {
		end = size
	}
	result.Gap = result.Gap || w.active(w.files[w.at]) && size < w.log.Synced
	stopped := func() (scanEnd, error) { return scanEnd{stopped: true, offset: end}, nil }
	if _, err := w.startup(w.file, w.files[w.at], size, budget); err != nil {
		return scanned, err
	}
	if *budget <= 0 { // too little for the startup sections, or for a batch
		if !w.skip(result) {
			return stopped()
		}
		return scanned, nil
	}
	if end == 0 {
		scanned.head, err = readHead(w.file) // no record was left to pass
		return scanned, err
	}
	windows, linked := w.windows(size, audit.Link{}, budget), w.at+1 == len(w.files)
	for span := int64(firstWindow); end > 0; span = min(2*span, securityLogWindow) {
		if err := ctx.Err(); err != nil {
			return scanned, err
		}
		if *budget <= 0 {
			return stopped()
		}
		window, err := windows.Read(end, span, *budget)
		if err != nil {
			return scanned, err
		}
		if window.Short {
			if !w.skip(result) {
				return stopped()
			}
			end = window.Next
			continue
		}
		first, batches, next := window.Batches[0], window.Batches, window.Next
		again := !linked && first.Start == 0 && first.Trailer != nil
		if again {
			batches, next = batches[1:], min(end, first.End)
		}
		for _, b := range slices.Backward(batches) {
			if stop, full := w.show(b, end, query, limit, result); full {
				return scanEnd{stopped: true, offset: stop}, nil
			}
			if b.Start == 0 {
				scanned.head = batchHead(b)
			}
			w.passed = true
		}
		end = next
		if !again {
			continue
		}
		// The older file tells what its first batch goes on from: judge it with that.
		link, err := w.link(first, budget, result)
		if err != nil && !errors.Is(err, errBudget) {
			return scanned, err
		}
		if *budget <= 0 {
			if !w.skip(result) {
				return stopped()
			}
			scanned.head = batchHead(first)
			return scanned, nil
		}
		windows, linked = w.windows(size, link, budget), true
	}
	return scanned, nil
}

// show adds the requests of b before end that query matches to r, newest first.
// full reports that the page holds limit requests then, and stop where the next one
// goes on.
func (w *walk) show(b *audit.Batch, end int64, query Query, limit int, r *Result) (stop int64, full bool) {
	lines := b.Lines
	if cut := slices.IndexFunc(lines, func(l audit.Line) bool { return l.Start >= end }); cut >= 0 {
		lines = lines[:cut]
	}
	if b.State == audit.BatchIncomplete || b.State == audit.BatchExcluded {
		return 0, false // the writer never confirmed these records
	}
	if !b.State.Trusted() {
		r.Gap = true
		r.Unreadable += max(len(lines), 1)
		return 0, false
	}
	r.Gap = r.Gap || b.Broken // the older file ends with an open batch of its run
	for i := range slices.Backward(lines) {
		if view, ok := w.request(&lines[i], query, r); ok {
			r.Items = append(r.Items, view)
			if len(r.Items) >= limit {
				return lines[i].Start, true
			}
		}
	}
	return 0, false
}

// request decodes a request's final record and applies the filters. One that
// cannot be decoded is counted, not hidden.
func (w *walk) request(l *audit.Line, query Query, r *Result) (RequestView, bool) {
	switch l.Kind {
	case audit.RequestForwarded, audit.RequestRejected, audit.RequestUnknown, audit.RequestPreflight:
	default:
		return RequestView{}, false
	}
	if query.ref != "" && l.RequestID != query.ref {
		return RequestView{}, false
	}
	if outside(l, query) {
		return RequestView{}, false
	}
	if !decodeRecord(l.Text, &w.event) {
		r.Unreadable++
		return RequestView{}, false
	}
	view := View(w.event)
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
