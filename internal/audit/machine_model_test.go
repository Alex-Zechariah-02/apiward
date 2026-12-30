// The model of the state machine tests: which records a log has acknowledged,
// refused or counted, by docs/logs.md, and
// nothing on how the package stores them.

package audit

import (
	"path/filepath"
	"slices"
	"time"

	"pgregory.net/rapid"
)

// fate is what the log said about a record.
type fate string

const (
	// kept was acknowledged: the files hold it once until its file is evicted.
	kept fate = "kept"
	// refused was not saved: no file holds it.
	refused fate = "refused"
	// queued was not waited for: a file holds it, or a loss record counts it.
	queued fate = "queued"
	// unsure may be there once: its answer was cut off, or a crash came first.
	unsure fate = "unsure"
)

// entry is one record that a sequence gave to a log.
type entry struct {
	id, kind string
	at       time.Time
	group    int
	fate     fate
	after    time.Time // the log's mark before it, zero in a later run
	file     string    // where it was last seen, "" for nowhere
}

func (e *entry) key() string { return e.kind + " " + e.id }

// unit is one log and its model.
type unit struct {
	r    *rig
	name string
	live string // the folder of the active file
	path int    // the archive path that its settings name
	tie  tie
	run  int // the ID that this run works with
	// adopted is how often the log has begun to use an archive.
	adopted int
	s       Settings
	log     *AuditLog
	valve   *valve
	// signed is called once, before the next checkpoint is signed.
	signed func()
	// stalled is set while the log's disk may refuse a write.
	stalled bool

	entries []*entry
	// Every file that was ever seen rotated, and the records of evictions,
	// losses and replaced files, by the file or the record that they name.
	seen    map[string]string
	evicted map[string]line
	losses  map[string]uint64
	ends    map[string]int64
	// blind is set once a file went that no step saw: what it held is unknown.
	blind bool
	// again are the files that a crash may have brought back.
	again map[string]bool
	torn  int // the incomplete records that crashes left
	// owed are the admissions that this run must mark as unknown.
	owed []string
	// may is how often an admission may be marked: a start sees no mark on a disk
	// that is away, and no outcome there, which away notes.
	may  map[string]int
	away map[string]bool
	last view // at the end of the last step, and the disk then at its path
	disk int
	// marked are the admissions seen as unknown, and judged the evictions seen.
	marked, judged map[string]bool
	// base is what the losses counted when a crash last cut the count off.
	base uint64
	lame bool // the last stop was no clean one
	// gap is set while an outcome that this run was given is in no file, and vague
	// while that is possible: a stop is then no clean one.
	gap, vague bool
	// read is the content of each file seen, by its place, name, size and time.
	read map[string][]byte
}

func newUnit(r *rig, name string) *unit {
	return &unit{r: r, name: name, live: filepath.Join(r.base, name), last: view{}, seen: map[string]string{}, evicted: map[string]line{},
		losses: map[string]uint64{}, ends: map[string]int64{}, again: map[string]bool{}, marked: map[string]bool{}, judged: map[string]bool{}, may: map[string]int{}, away: map[string]bool{}, read: map[string][]byte{}}
}

func (u *unit) active() string { return filepath.Join(u.live, u.name+".log") }
func (u *unit) vault() string  { return filepath.Join(u.live, "vault") }

// evicts reports whether the log deletes its oldest files.
func (u *unit) evicts() bool { return u.s.WhenFull == FullEvict }

// stopped notes what a stop means for the records: a sound one has written every
// record and count, and another may have left a refused record in the file.
func (u *unit) stopped(sound bool) {
	u.lame, u.gap, u.vague = !sound, false, false
	for _, e := range u.entries {
		e.after = time.Time{}
		if !sound && (e.fate == queued || e.fate == refused) {
			e.fate = unsure
		}
	}
}

// crashed notes a crash whose image was taken before the entries from first on
// were answered.
func (u *unit) crashed(first int) {
	u.stopped(false)
	for _, e := range u.entries[first:] {
		e.fate = unsure
	}
}

// hidden reports whether the record of the eviction of a file can have gone with a
// later file that no step saw.
func (u *unit) hidden(name string) bool {
	for later := range u.evicted {
		if later > name && u.seen[later] == "" {
			return true
		}
	}
	return false
}

// evictedFor reports whether an eviction explains that e is gone, and whether
// that is certain.
func (u *unit) evictedFor(e *entry) (explained, certain bool) {
	if e.file != "" {
		_, gone := u.evicted[e.file]
		gone = gone || u.hidden(e.file)
		return gone, gone
	}
	for name, record := range u.evicted {
		// A file before that one can be gone with its record too.
		if u.seen[name] == "" && !e.at.After(record.Last) {
			return true, false
		}
	}
	return false, false
}

// expect works out which admissions a start on the present files must mark as
// unknown: those without an outcome that are at most outcomeLimit older than the
// last record of a run that was not stopped cleanly, and after each file that is
// missing.
func (u *unit) expect(t *rapid.T) {
	u.owed = nil
	v := u.look(t)
	u.fold(t, v)
	if u.lame {
		u.base, u.lame = u.lossSum(), false
	}
	n := u.r.paths[u.path]
	files := []string{u.name + ".log"}
	// An archive that is away may hold an outcome, so only the active file counts.
	if u.tie.id == 0 || u.tie.path != u.path || n >= 0 && u.r.all[n].valid() == u.tie.id {
		files = u.atHand(v, true)
	}
	var lines []line
	for _, name := range files {
		lines = append(lines, retained(v, files, name)...)
	}
	var last line
	var newest time.Time // of the last record that shows a gateway at work
	open := map[string]time.Time{}
	var order []string
	for _, record := range lines {
		if record.Kind != KindChain {
			last = record
		}
		switch record.Kind {
		case RequestUnknown, KindRecovered, KindRotated, KindCheckpoint, KindChain, KindEvicted, KindLoss:
			// A start can write these while it still has admissions to mark.
		default:
			newest = record.Time
		}
		switch record.Kind {
		case KindClosed:
			clear(open)
		case KindRotated, KindRecovered:
			// A file that is not at hand can hold an outcome of what came before. A
			// replaced file without a name was new and held nothing.
			if (record.Kind == KindRotated || record.Reason == reasonSync || record.Reason == reasonRotation) && record.File != "" && !slices.Contains(files, record.File) {
				clear(open)
			}
		case RequestAdmitted:
			open[record.RequestID] = record.Time
			order = append(order, record.RequestID)
		case RequestForwarded, RequestRejected, RequestUnknown:
			delete(open, record.RequestID)
		}
	}
	if len(lines) == 0 || last.Kind == KindClosed {
		return
	}
	held := u.held(v)
	for _, id := range order {
		if at, waits := open[id]; waits && !at.Before(newest.Add(-outcomeLimit)) && !at.After(newest) {
			u.owed = append(u.owed, id)
			u.may[id] = held[RequestUnknown+" "+id] + 1
			u.away[id] = held[RequestForwarded+" "+id] > 0
		}
	}
}

// held counts the records of the log in v by their key.
func (u *unit) held(v view) map[string]int {
	found := map[string]int{}
	for name, file := range v {
		end, replaced := u.ends[name]
		for _, record := range file.lines {
			if !replaced || record.start < end {
				found[record.key()]++
			}
		}
	}
	return found
}

// assemble drops the records of a batch that a crash can leave without its trailer.
func assemble(lines []line) []line {
	var whole, batch []line
	var run string
	for _, record := range lines {
		if len(batch) > 0 && boot(record) != run {
			batch = nil
		}
		batch = append(batch, record)
		run = boot(record)
		if record.Kind == KindChain {
			whole = append(whole, batch...)
			batch = nil
		}
	}
	return whole
}

// The machine builds its own view of the retained records. Only a recovery
// in a supplied file can take the failed tail, or a line that a crash cut and a
// start ended, out of that view.
// A record counts only as part of a batch that its trailer closes.
func retained(v view, files []string, name string) []line {
	lines := v[name].lines
	for _, next := range files {
		for _, r := range assemble(v[next].lines) {
			// Each file bears the name of the active one, the last, until it rotates.
			named := r.File == name
			if r.File == files[len(files)-1] {
				named = next == name
			}
			switch {
			case r.Kind != KindRecovered || !named:
			case r.Reason == "":
				lines = slices.DeleteFunc(slices.Clone(lines), func(l line) bool { return l.start == r.Offset })
			case r.Reason == reasonSync || r.Reason == reasonRotation:
				for len(lines) > 0 && lines[len(lines)-1].start >= r.Offset {
					lines = lines[:len(lines)-1]
				}
			}
		}
	}
	return assemble(lines)
}
