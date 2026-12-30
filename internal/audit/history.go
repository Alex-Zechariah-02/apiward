// What a start learns from the retained log: the admissions without an outcome
// near the end of a run that did not stop cleanly. Damage or a missing file can
// hide an outcome, so no admission before one counts.
package audit

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// recordTail is what the batches read so far say about the last run.
type recordTail struct {
	open       map[string]admission // without an outcome, by request ID
	admitted   int
	last       time.Time // of the last event that shows the gateway at work
	kind       string    // of the last event
	unreadable int
}

type admission struct {
	place int
	at    time.Time
	text  []byte
}

// unfinished reads the first end bytes of active, the file at path, and those of
// files, oldest first and those of the archive folder own included, that reach
// back to the outcome window. That window ends at the last event that shows the
// gateway at work.
func unfinished(active io.ReaderAt, path string, end int64, window time.Duration, own *securitylog.Archive, files ...securitylog.File) (pending []scanned, unreadable int, closed bool, err error) {
	if closed, err := closedTail(active, end); closed || err != nil {
		return nil, 0, closed, err
	}
	h := newHistory(&Opener{own: own}, path)
	defer func() { err = errors.Join(err, h.files.Close()) }()
	for _, f := range files {
		h.add(source{file: f}, true)
	}
	h.add(source{file: securitylog.File{Dir: filepath.Dir(path), Name: filepath.Base(path)}, active: active, end: end}, true)
	// No event at work is older than the first record of the newest file that has one.
	var oldest time.Time
	inside := func(at time.Time) bool { return at.IsZero() || !at.Before(oldest) }
	start, err := h.heads(context.Background(), len(h.list), func(s *source) bool {
		if oldest.IsZero() && s.served && !s.head.Time.IsZero() {
			oldest = s.head.Time.Add(-window)
		}
		return inside(s.head.Time)
	})
	if err != nil {
		return nil, 0, false, err
	}
	var tail recordTail
	noted := map[Conflict]bool{}
	// A conflict in a file before end hides what is in that file and before it. One
	// in no file of the list hides everything.
	conflicts := func(end int) {
		for _, c := range h.known.Conflicts() {
			at := max(h.place(c.doubt), h.place(c.holder))
			if !noted[c] && at < end && (at >= 0 || end == len(h.list)) {
				noted[c] = true
				tail.gap(c.File, c.Offset, 1)
			}
		}
	}
	err = h.scan(context.Background(), start, len(h.list), func(s *source, b *Batch) {
		if b.Start == 0 {
			conflicts(h.place(s.file.Plain()))
		}
		if b.Start == 0 && inside(s.head.Time) && h.missing(s.previous()) {
			tail.gap(s.previous(), 0, 1)
		}
		if b.authoritative() {
			for i := range b.Lines {
				if l := &b.Lines[i]; l.replaces() && inside(l.Time) && h.missing(l.Control.File) {
					tail.gap(l.Control.File, 0, 1)
				}
			}
		}
		tail.accept(b)
	})
	if err != nil {
		return nil, 0, false, err
	}
	conflicts(len(h.list))
	pending = tail.pending(window)
	return pending, tail.unreadable, tail.kind == KindClosed || tail.kind == "" && tail.unreadable == 0, nil
}

// closedTail reports whether the last whole batch of the first end bytes of file
// ends with audit.closed. It reads two records' length, so a clean stop skips
// decoding the file, and a break of the run counts when it is that near. A batch
// that goes on from an older file is not judged here.
func closedTail(file io.ReaderAt, end int64) (bool, error) {
	known := NewExclusions("")
	win, err := NewBatchWindows(file, "", end, Link{}, known).Read(end, 2*MaxRecordBytes, 2*MaxRecordBytes)
	if err != nil {
		return false, err
	}
	var tail recordTail
	run, linked := "", true // of the last batch that counts, and whether what was read of it hangs together
	for _, b := range win.Batches {
		tail.accept(b)
		if b.authoritative() {
			run, linked = b.Run, b.Anchor == AnchorChain && (linked || b.Run != run)
		}
	}
	return tail.kind == KindClosed && linked && len(known.Conflicts()) == 0, nil
}

// gap notes count records of the file name, from offset on, that can hold any
// outcome still missing.
func (tail *recordTail) gap(name string, offset int64, count int) {
	if tail.unreadable == 0 {
		diagnose(slog.LevelWarn, "incomplete audit history", "file", name, "offset", offset, "unreadable", count)
	}
	tail.open, tail.kind = nil, ""
	tail.unreadable += count
}

func (tail *recordTail) accept(b *Batch) {
	if b.State == BatchIncomplete || b.State == BatchExcluded {
		return
	}
	if !b.authoritative() {
		tail.gap(b.File, b.Start, b.physical())
		return
	}
	for i := range b.Lines {
		l := &b.Lines[i]
		tail.kind = l.Kind
		if !owingKind(l.Kind) {
			tail.last = l.Time
		}
		switch l.Kind {
		case KindClosed:
			if i == len(b.Lines)-1 {
				tail.open, tail.unreadable = nil, 0
			}
		case RequestAdmitted:
			if l.RequestID == "" {
				continue
			}
			if tail.open == nil {
				tail.open = map[string]admission{}
			}
			tail.open[l.RequestID] = admission{tail.admitted, l.Time, slices.Clone(l.Text)}
			tail.admitted++
		case RequestForwarded, RequestRejected, RequestUnknown:
			delete(tail.open, l.RequestID)
		}
	}
}

// pending decodes the admissions of the last window without an outcome.
func (tail *recordTail) pending(window time.Duration) (found []scanned) {
	cutoff := tail.last.Add(-window)
	for _, a := range slices.SortedFunc(maps.Values(tail.open), func(a, b admission) int { return cmp.Compare(a.place, b.place) }) {
		if a.at.Before(cutoff) || a.at.After(tail.last) {
			continue
		}
		var record scanned
		if json.Unmarshal(a.text, &record) != nil {
			tail.unreadable++
			continue
		}
		found = append(found, record)
	}
	return found
}
