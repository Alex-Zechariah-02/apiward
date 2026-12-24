// Startup scans the audit history backwards to match admissions with later outcomes.

package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

type recordTail struct {
	records    []scanned
	last       time.Time
	kind       string
	unreadable int
}

// unfinished reads the first end bytes of active, the file at path, then files
// from the newest. It stops at the outcome window or the last clean stop,
// whichever comes first.
func unfinished(active io.ReaderAt, path string, end int64, window time.Duration, files ...securitylog.File) ([]scanned, int, bool, error) {
	var newest, cutoff time.Time
	var pending []scanned
	unreadable := 0
	seen := map[string]bool{}
	for i := len(files); i >= 0; i-- {
		name := path
		var tail recordTail
		var err error
		if i < len(files) {
			name = files[i].Path()
			tail, err = scanTail(name, cutoff)
		} else {
			tail, err = scanPlain(active, end, cutoff)
		}
		if err != nil {
			return nil, 0, false, fmt.Errorf("reading audit history %s: %w", name, err)
		}
		if tail.kind == "" {
			unreadable += tail.unreadable
			continue
		}
		if newest.IsZero() {
			if tail.kind == KindClosed {
				return nil, unreadable + tail.unreadable, true, nil
			}
			newest = tail.last
			cutoff = newest.Add(-window)
		} else if tail.last.Before(cutoff) || tail.kind == KindClosed {
			break
		}

		unreadable += tail.unreadable
		for _, record := range slices.Backward(tail.records) {
			if record.Time.Before(cutoff) || record.Time.After(newest) || seen[record.RequestID] {
				continue
			}
			seen[record.RequestID] = true
			if record.Kind == RequestAdmitted {
				pending = append(pending, record)
			}
		}
		if len(tail.records) > 0 && tail.records[0].Kind == KindClosed {
			break
		}
	}
	slices.Reverse(pending)
	return pending, unreadable, newest.IsZero(), nil
}

// scanTail scans the rotated file at path.
func scanTail(path string, cutoff time.Time) (tail recordTail, err error) {
	if strings.HasSuffix(path, securitylog.PackedSuffix) {
		damage, err := readPacked(path, func(input io.Reader) error {
			var scanErr error
			tail, scanErr = scanRecords(input, cutoff)
			return scanErr
		})
		return tail, errors.Join(damage, err)
	}
	file, _, err := filecheck.OpenRegular(path)
	if err != nil {
		return tail, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	end, err := End(file)
	if err != nil {
		return tail, err
	}
	if end > MaxAuditBytes {
		return tail, fmt.Errorf("audit history exceeds %d bytes", MaxAuditBytes)
	}
	return scanPlain(file, end, cutoff)
}

// scanPlain scans the first end bytes of file. Without a cutoff it reads only
// the tail of a file that ends with a clean stop.
func scanPlain(file io.ReaderAt, end int64, cutoff time.Time) (tail recordTail, err error) {
	if cutoff.IsZero() {
		closed, err := closedTail(file, end)
		if err != nil {
			return tail, err
		}
		if closed && end > 0 {
			return recordTail{kind: KindClosed}, nil
		}
	}
	return scanRecords(io.NewSectionReader(file, 0, end), cutoff)
}

func scanRecords(input io.Reader, cutoff time.Time) (recordTail, error) {
	var tail recordTail
	reader := bufio.NewReaderSize(input, MaxRecordBytes)
	overflow := false
	for {
		line, err := reader.ReadSlice('\n')
		switch {
		case errors.Is(err, io.EOF):
			return tail, nil
		case errors.Is(err, bufio.ErrBufferFull):
			overflow = true
		case err == nil:
			var record scanned
			if overflow || json.Unmarshal(bytes.TrimSpace(line), &record) != nil || record.Kind == "" || record.Time.IsZero() {
				tail.unreadable++
			} else {
				tail.add(record, cutoff)
			}
			overflow = false
		default:
			return recordTail{}, err
		}
	}
}

func (tail *recordTail) add(record scanned, cutoff time.Time) {
	tail.last = record.Time
	if record.Kind != KindChain {
		tail.kind = record.Kind
	}
	switch record.Kind {
	case KindClosed:
		clear(tail.records)
		tail.records = append(tail.records[:0], record)
		tail.unreadable = 0
	case RequestAdmitted, RequestForwarded, RequestRejected, RequestUnknown:
		if record.RequestID != "" && !record.Time.Before(cutoff) {
			tail.records = append(tail.records, record)
		}
	}
}
