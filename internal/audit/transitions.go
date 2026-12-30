// Read-only lookup of durable transition events across the retained log.

package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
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
	// TraceUnknown: no file read proves it, but one that is away, missing or
	// damaged may hold it.
	TraceUnknown
)

type transitionScan struct {
	wanted  map[string]TransitionMatch
	found   map[string]bool
	unknown map[string]bool    // a file that was not read whole can hold it
	evicted map[string]bool    // by plain name, as read
	read    map[string]*source // the files read
	files   *Opener
	path    string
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
		scan := transitionScan{wanted: wanted, found: map[string]bool{}, unknown: map[string]bool{}, evicted: maps.Clone(s.Evicted), read: map[string]*source{}, files: a.Opener(), path: a.path}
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

// all reads the runs of snapshot, newest first, until every event is found. A
// batch proves an event only when its run is whole up to there, so each run is
// read from its start. What the files read may lack is noted as unknown.
func (s *transitionScan) all(ctx context.Context, snapshot Snapshot) error {
	h := newHistory(s.files, snapshot.Path)
	h.known = snapshot.Exclusions()
	for _, f := range snapshot.Files {
		if err := s.add(ctx, h, f, snapshot.Copies); err != nil {
			return err
		}
	}
	h.add(source{file: securitylog.File{Dir: filepath.Dir(snapshot.Path), Name: filepath.Base(snapshot.Path)}, active: snapshot.Active, end: snapshot.Synced}, true)
	for end := len(h.list); end > 0 && len(s.found) < len(s.wanted); {
		start, err := h.heads(ctx, end, func(f *source) bool { return f.previous() != "" && f.head.Seq != 1 })
		if err != nil {
			return err
		}
		if err := s.run(ctx, h, start, end); err != nil {
			return err
		}
		end = start
	}
	h.known.Absent(func(name string) bool { return !h.missing(name) || s.evicted[name] })
	for _, c := range h.known.Conflicts() {
		s.clash(h, c)
	}
	for _, f := range s.read {
		if name := f.previous(); h.missing(name) && !s.evicted[name] {
			s.gap(name, 0)
		}
	}
	return nil
}

// add puts the rotation f in h, after it those of copies, told by their ends,
// that differ from f in between: a damaged file must not hide the event that its
// whole copy holds. A file that can hold no wanted event is not read.
func (s *transitionScan) add(ctx context.Context, h *history, f securitylog.File, copies []securitylog.File) error {
	needed := false
	for _, match := range s.wanted {
		needed = needed || !match.after(f.Rotated)
	}
	h.add(source{file: f}, needed)
	for _, other := range copies {
		if !needed || other.Plain() != f.Plain() {
			continue
		}
		same, err := sameContent(ctx, f, other, s.files.describe)
		if err != nil && other.Dir == f.Dir && ctx.Err() == nil {
			continue // as the listing hides an unreadable form of a listed file
		}
		if err != nil {
			return fmt.Errorf("reading the copy %s of an audit rotation: %w", other.Path(), err)
		}
		if !same {
			h.add(source{file: other, copied: true}, true)
		}
	}
	return nil
}

// run looks for the events, and for the names of evicted files, in the files of h
// from start up to end.
func (s *transitionScan) run(ctx context.Context, h *history, start, end int) error {
	breaks := map[*source]int64{} // where the first batch without authority starts
	err := h.scan(ctx, start, end, func(f *source, b *Batch) {
		if b.Start == 0 {
			s.read[b.File] = f
		}
		if b.State == BatchIncomplete || b.State == BatchExcluded {
			return
		}
		if !b.authoritative() {
			if _, known := breaks[f]; !known {
				breaks[f] = b.Start
			}
			return
		}
		for i := range b.Lines {
			l := &b.Lines[i]
			if l.Kind == KindEvicted {
				s.evicted[l.Control.File] = true
			}
			if l.Control == nil || !l.identified {
				continue
			}
			match, wanted := s.wanted[l.Control.Transition]
			if wanted && l.Kind == match.Kind && (match.Reason == "" || match.Reason == l.Control.Reason) {
				s.found[l.Control.Transition] = true
			}
		}
	})
	if err != nil {
		return err
	}
	whole := map[string]bool{}
	for i := start; i < end; i++ {
		if _, broken := breaks[&h.list[i]]; !broken {
			whole[h.list[i].file.Plain()] = true
		}
	}
	for i := start; i < end; i++ {
		if at, broken := breaks[&h.list[i]]; broken && !whole[h.list[i].file.Plain()] {
			s.gap(h.list[i].file.Plain(), at)
		}
	}
	return nil
}

// gap notes that the file name can hold an event that no batch proves. Only the
// first gap that hides an event is logged.
func (s *transitionScan) gap(name string, offset int64) {
	if count, _ := s.hide(name); count > 0 {
		diagnose(slog.LevelWarn, "incomplete transition evidence", "file", name, "offset", offset)
	}
}

// clash is gap for the conflict c, which hides no event of a file newer than those in it.
func (s *transitionScan) clash(h *history, c Conflict) {
	name := c.File
	if at := h.reach(c); at >= 0 {
		name = h.list[at].file.Plain()
	}
	if count, first := s.hide(name); count > 0 {
		diagnose(slog.LevelWarn, "incomplete transition evidence", "file", c.where(), "offset", c.Offset, "reason", c.Reason, "transitions", count, "first", first)
	}
}

// hide marks the events that the file name can hold and nothing proves as unknown. It
// returns how many it marked and the lowest ID of them.
func (s *transitionScan) hide(name string) (count int, first string) {
	f, rotated := securitylog.Parse(name, s.path)
	for id, match := range s.wanted {
		if s.found[id] || s.unknown[id] || rotated && match.after(f.Rotated) {
			continue
		}
		s.unknown[id] = true
		if count == 0 || id < first {
			first = id
		}
		count++
	}
	return count, first
}

// reach is the time from which the files read hold every record: that of the
// oldest first record in the unbroken run of files that ends at the active
// file, or a time after every record when the active file has none. unread is
// the file that the oldest one of that run names as rotated before it, or "".
func (s *transitionScan) reach(active string) (from time.Time, unread string) {
	from, unread = time.Unix(1<<40, 0), active
	for s.read[unread] != nil && !s.read[unread].head.Time.IsZero() {
		f := s.read[unread]
		delete(s.read, unread) // a marker that names a newer file ends the run
		from, unread = f.head.Time, f.previous()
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
		case s.unknown[id] || !covered(match):
			traces[id] = TraceUnknown
		default:
			traces[id] = TraceAbsent
		}
	}
	return traces
}
