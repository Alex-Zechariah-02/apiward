// Read-only lookup of durable transition events across the retained log.

package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// TransitionMatch selects an event for a transition. A nonempty Reason
// distinguishes a stored refusal from other refusals using the same ID. No
// matching event is older than Since; the zero Since is unknown. After is the
// log's Mark from before the event could be recorded in this process, zero for
// an event of unknown age: no file named at or before it holds the event.
type TransitionMatch struct {
	Kind   string
	Reason string
	Since  time.Time
	After  time.Time
}

// after reports whether the event is in no file rotated at at or earlier.
func (m TransitionMatch) after(at time.Time) bool {
	return !m.After.IsZero() && !at.After(m.After)
}

// Trace is what FindTransitions learned about one transition's event.
type Trace uint8

const (
	// TraceAbsent: no retained file holds the event.
	TraceAbsent Trace = iota
	// TraceFound: a retained file holds it.
	TraceFound
	// TraceUnknown: no file read holds it, but the archive folder may be
	// away with a file that does, or a damaged file may hold it.
	TraceUnknown
)

type transitionScan struct {
	wanted map[string]TransitionMatch
	found  map[string]bool
	ends   map[string]int64
	heads  map[string]fileHead // by plain name
	files  *Opener
}

// fileHead is the time of a file's first record and the file it names as
// rotated before it.
type fileHead struct {
	at       time.Time
	previous string
}

// FindTransitions looks for each requested ID's event in the synced active
// log and the retained rotations, including compressed archives. The files are
// those of one Snapshot, so the archiver removes none before they are read and
// the writer goes on. While the writer still holds such an event, the lookup
// fails at once.
func (a *AuditLog) FindTransitions(ctx context.Context, wanted map[string]TransitionMatch) (traces map[string]Trace, err error) {
	if len(wanted) == 0 {
		return nil, nil
	}
	// Before the snapshot, whose synced bytes then hold every answered record.
	if a.late.holds(wanted) {
		return nil, errUnsettled
	}
	replaced := a.recoveries.Load()
	err = a.Snapshot(ctx, func(s Snapshot) (err error) {
		if s.Active == nil {
			return errors.New("the active audit file is absent")
		}
		defer func() { err = errors.Join(err, s.Active.Close()) }()
		// A file replaced since then ends before the records that were not synced, which this snapshot still shows.
		if a.currentHealth() == healthDown || a.recoveries.Load() != replaced {
			return errDown
		}
		scan := transitionScan{wanted: wanted, found: make(map[string]bool, len(wanted)), ends: map[string]int64{}, heads: map[string]fileHead{}, files: a.Opener()}
		defer func() { err = errors.Join(err, scan.files.Close()) }()
		if err := scan.all(ctx, s); err != nil {
			return err
		}
		// A damaged file that nothing proves a copy may hold the event.
		read := func(match TransitionMatch) bool {
			return !slices.ContainsFunc(s.Unproven, func(f securitylog.File) bool { return !match.after(f.Rotated) })
		}
		if !a.archive.hidden(s.Files) {
			traces = scan.traces(read)
			return nil
		}
		from, unread := scan.reach(filepath.Base(a.path))
		older, named := securitylog.Parse(unread, a.path)
		traces = scan.traces(func(match TransitionMatch) bool {
			// Since is the controller's time, which a clock set back leaves
			// ahead of the records: it proves nothing about a file known to be
			// away.
			if named {
				return read(match) && match.after(older.Rotated)
			}
			return read(match) && s.Unlisted == nil && !match.Since.Before(from)
		})
		return nil
	})
	return traces, err
}

// all reads the files of snapshot, newest first, until every event is found
// or no older file can hold one that is not. An archived file that cannot be
// proven ends the lookup: the listing of the next one tells whether the archive is
// away.
func (s *transitionScan) all(ctx context.Context, snapshot Snapshot) error {
	active := io.NewSectionReader(snapshot.Active, 0, snapshot.Synced)
	if err := s.read(ctx, active, filepath.Base(snapshot.Path)); err != nil {
		return fmt.Errorf("reading active audit log: %w", err)
	}
	for _, file := range slices.Backward(snapshot.Files) {
		if s.past(file) {
			return nil
		}
		if err := s.rotated(ctx, file); err != nil {
			return fmt.Errorf("reading audit rotation %s: %w", file.Name, err)
		}
		if err := s.copies(ctx, file, snapshot.Copies); err != nil {
			return err
		}
	}
	return nil
}

// copies reads those of copies, told by their ends, that differ from file in
// between: a damaged file must not hide the record that its whole copy holds.
func (s *transitionScan) copies(ctx context.Context, file securitylog.File, copies []securitylog.File) error {
	for _, other := range copies {
		if other.Plain() != file.Plain() || len(s.found) == len(s.wanted) {
			continue
		}
		same, err := sameContent(ctx, file, other, s.files.describe)
		if err != nil && other.Dir == file.Dir && ctx.Err() == nil {
			continue // as the listing hides an unreadable form of a listed file
		}
		if err == nil && !same {
			err = s.rotated(ctx, other)
		}
		if err != nil {
			return fmt.Errorf("reading the copy %s of an audit rotation: %w", other.Path(), err)
		}
	}
	return nil
}

// past reports whether file and every older one hold no event still wanted. It
// compares names, which only rise within a process, and never record times: a
// clock set back stamps a new record earlier than an old file.
func (s *transitionScan) past(file securitylog.File) bool {
	for id, match := range s.wanted {
		if !s.found[id] && !match.after(file.Rotated) {
			return false
		}
	}
	return true
}

// reach is the time from which the files read hold every record: that of the
// oldest first record in the unbroken run of files that ends at the active
// file, or a time after every record when the active file has none. unread is
// the file that the oldest one of that run names as rotated before it, or "".
func (s *transitionScan) reach(active string) (from time.Time, unread string) {
	from, unread = time.Unix(1<<40, 0), active
	for !s.heads[unread].at.IsZero() {
		head := s.heads[unread]
		delete(s.heads, unread) // a marker that names a newer file ends the run
		from, unread = head.at, head.previous
	}
	return from, unread
}

// traces gives each requested ID its Trace; an event not found is unknown
// unless covered reports that the files read would hold it.
func (s *transitionScan) traces(covered func(TransitionMatch) bool) map[string]Trace {
	traces := make(map[string]Trace, len(s.wanted))
	for id, match := range s.wanted {
		switch {
		case s.found[id]:
			traces[id] = TraceFound
		case !covered(match):
			traces[id] = TraceUnknown
		default:
			traces[id] = TraceAbsent
		}
	}
	return traces
}

func (s *transitionScan) rotated(ctx context.Context, rotation securitylog.File) (err error) {
	file, info, err := s.files.regular(rotation)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	name := rotation.Plain()
	if rotation.Packed {
		damage, err := unpack(file, func(input io.Reader) error {
			return s.read(ctx, input, name)
		})
		return errors.Join(damage, err)
	}
	return s.read(ctx, io.NewSectionReader(file, 0, info.Size()), name)
}

type transitionLine struct {
	ID         string `json:"event_id"`
	Transition string `json:"transition"`
	Kind       string `json:"kind"`
	Reason     string `json:"reason"`
	File       string `json:"file"`
	Offset     int64  `json:"offset"`
}

func (s *transitionScan) read(ctx context.Context, input io.Reader, name string) error {
	reader := bufio.NewReaderSize(input, MaxRecordBytes)
	end, replaced := s.ends[name]
	var offset, start, pendingAt int64
	var pending string
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, err := reader.ReadSlice('\n')
		offset += int64(len(line))
		switch {
		case errors.Is(err, io.EOF):
			if pending != "" {
				s.found[pending] = true
			}
			return nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case err != nil:
			return err
		}
		if start == 0 && offset == int64(len(line)) {
			at, _ := recordTime(line)
			s.heads[name] = fileHead{at: at, previous: rotatedBefore(line)}
		}
		var record transitionLine
		complete := offset-start == int64(len(line)) && (!replaced || offset <= end)
		if complete && (bytes.Contains(line, []byte(`"transition"`)) || bytes.Contains(line, []byte(`"audit.recovered"`))) {
			if json.Unmarshal(line, &record) != nil {
				record = transitionLine{}
			}
		}
		pending = s.accept(record, pending, pendingAt)
		pendingAt = start
		start = offset
	}
}

func (s *transitionScan) accept(record transitionLine, pending string, offset int64) string {
	form := recoveryOf(record.Kind, record.File, record.Reason)
	torn := form == recoveryTorn && record.Offset == offset
	if pending != "" && !torn {
		s.found[pending] = true
	}
	// Replacement leaves an unsynced tail in the rotated file it names.
	if form == recoveryReplaced {
		s.ends[record.File] = record.Offset
	}
	match, wanted := s.wanted[record.Transition]
	if wanted && record.ID != "" && record.Kind == match.Kind && (match.Reason == "" || record.Reason == match.Reason) {
		return record.Transition
	}
	return ""
}
