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

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// TransitionMatch selects an event for a transition. A nonempty Reason
// distinguishes a stored refusal from other refusals using the same ID. No
// matching event is older than Since; the zero Since is unknown.
type TransitionMatch struct {
	Kind   string
	Reason string
	Since  time.Time
}

// Trace is what FindTransitions learned about one transition's event.
type Trace uint8

const (
	// TraceAbsent: no retained file holds the event.
	TraceAbsent Trace = iota
	// TraceFound: a retained file holds it.
	TraceFound
	// TraceUnknown: no file read holds it, but the archive folder may be
	// away with a file that does.
	TraceUnknown
)

type transitionScan struct {
	wanted map[string]TransitionMatch
	found  map[string]bool
	ends   map[string]int64
	heads  map[string]fileHead // by plain name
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
// the writer goes on.
func (a *AuditLog) FindTransitions(ctx context.Context, wanted map[string]TransitionMatch) (traces map[string]Trace, err error) {
	if len(wanted) == 0 {
		return nil, nil
	}
	err = a.Snapshot(func(s Snapshot) (err error) {
		if s.Active == nil {
			return errors.New("the active audit file is absent")
		}
		defer func() { err = errors.Join(err, s.Active.Close()) }()
		if a.currentHealth() == healthDown {
			return errDown
		}
		scan := transitionScan{wanted: wanted, found: make(map[string]bool, len(wanted)), ends: map[string]int64{}, heads: map[string]fileHead{}}
		if err := scan.files(ctx, s); err != nil {
			return err
		}
		from := time.Time{}
		if a.archive.hidden(s.Files) {
			from = scan.reach(filepath.Base(a.path))
		}
		traces = scan.traces(from)
		return nil
	})
	return traces, err
}

// files reads the files of snapshot, newest first, until every event is found.
func (s *transitionScan) files(ctx context.Context, snapshot Snapshot) error {
	active := io.NewSectionReader(snapshot.Active, 0, snapshot.Synced)
	if err := s.read(ctx, active, filepath.Base(snapshot.Path)); err != nil {
		return fmt.Errorf("reading active audit log: %w", err)
	}
	for _, file := range slices.Backward(snapshot.Files) {
		if len(s.found) == len(s.wanted) {
			return nil
		}
		if err := s.rotated(ctx, file); err != nil {
			return fmt.Errorf("reading audit rotation %s: %w", file.Name, err)
		}
	}
	return nil
}

// reach is the time from which the files read hold every record: that of the
// oldest first record in the unbroken run of files that ends at the active
// file, or a time after every record when the active file has none.
func (s *transitionScan) reach(active string) time.Time {
	from := time.Unix(1<<40, 0)
	for name := active; !s.heads[name].at.IsZero(); {
		head := s.heads[name]
		delete(s.heads, name) // a marker that names a newer file ends the run
		from, name = head.at, head.previous
	}
	return from
}

// traces gives each requested ID its Trace; an event not found that may be
// older than from is unknown.
func (s *transitionScan) traces(from time.Time) map[string]Trace {
	traces := make(map[string]Trace, len(s.wanted))
	for id, match := range s.wanted {
		switch {
		case s.found[id]:
			traces[id] = TraceFound
		case match.Since.Before(from):
			traces[id] = TraceUnknown
		default:
			traces[id] = TraceAbsent
		}
	}
	return traces
}

func (s *transitionScan) rotated(ctx context.Context, rotation securitylog.File) (err error) {
	name := rotation.Plain()
	if rotation.Packed {
		damage, err := readPacked(rotation.Path(), func(input io.Reader) error {
			return s.read(ctx, input, name)
		})
		return errors.Join(damage, err)
	}
	file, info, err := filecheck.OpenRegular(rotation.Path())
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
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
