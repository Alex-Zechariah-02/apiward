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
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

type recordTail struct {
	records    []scanned
	last       time.Time
	kind       string
	unreadable int
}

// unfinished reads the first end bytes of active, the file at path, then files,
// those of the archive folder own included, from the newest. It stops at the
// outcome window or the last clean stop, whichever comes first. The window ends
// at the last record that a start writes only once it owes no outcome.
func unfinished(active io.ReaderAt, path string, end int64, window time.Duration, own *securitylog.Archive, files ...securitylog.File) (pending []scanned, unreadable int, closed bool, err error) {
	open := &Opener{own: own}
	defer func() { err = errors.Join(err, open.Close()) }()
	var newest, cutoff time.Time
	seen, found := map[string]bool{}, false
	for i := len(files); i >= 0; i-- {
		name := path
		var tail recordTail
		var err error
		if i < len(files) {
			name = files[i].Path()
			tail, err = scanTail(open, files[i], cutoff)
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
		if tail.kind == KindClosed && !found {
			return nil, unreadable + tail.unreadable, true, nil
		}
		if tail.kind == KindClosed || !tail.last.IsZero() && tail.last.Before(cutoff) {
			break
		}
		found = true
		if newest.IsZero() && !tail.last.IsZero() {
			newest = tail.last
			cutoff = newest.Add(-window)
		}

		unreadable += tail.unreadable
		for _, record := range slices.Backward(tail.records) {
			// An outcome that a start wrote counts whenever that start was.
			late := record.Kind != RequestUnknown && (record.Time.Before(cutoff) || record.Time.After(newest))
			if late || seen[record.RequestID] {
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
	return pending, unreadable, !found, nil
}

// scanTail scans the rotated file f, which open opens.
func scanTail(open *Opener, f securitylog.File, cutoff time.Time) (tail recordTail, err error) {
	file, _, err := open.regular(f)
	if err != nil {
		return tail, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	if f.Packed {
		damage, err := unpack(file, func(input io.Reader) error {
			var scanErr error
			tail, scanErr = scanRecords(input, cutoff)
			return scanErr
		})
		return tail, errors.Join(damage, err)
	}
	end, err := End(file)
	if err != nil {
		return tail, err
	}
	if end > largestFile {
		return tail, fmt.Errorf("audit history exceeds %d bytes", largestFile)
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

// early reports a kind that a start can write while it still owes outcomes, so
// its time does not show that the gateway served requests again.
func early(kind string) bool {
	switch kind {
	case RequestUnknown, KindRecovered, KindRotated, KindCheckpoint, KindChain, KindEvicted, KindLoss:
		return true
	}
	return false
}

func (tail *recordTail) add(record scanned, cutoff time.Time) {
	if !early(record.Kind) {
		tail.last = record.Time
	}
	if record.Kind != KindChain {
		tail.kind = record.Kind
	}
	switch record.Kind {
	case KindClosed:
		clear(tail.records)
		tail.records = append(tail.records[:0], record)
		tail.unreadable = 0
	case RequestAdmitted, RequestForwarded, RequestRejected, RequestUnknown:
		if record.RequestID != "" && (record.Kind == RequestUnknown || !record.Time.Before(cutoff)) {
			tail.records = append(tail.records, record)
		}
	}
}
