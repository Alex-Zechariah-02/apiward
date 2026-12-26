// A damaged file beside a whole archived one of its name that nothing proves a
// copy: no reader takes the archived one for all there is.

package audit

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// differing is a log whose oldest rotated file, which holds the outcome x, is
// compressed, while the archive holds another whole file of its name.
func differing(t *testing.T) (a *AuditLog, r *archiver, f *faulty) {
	t.Helper()
	a, r = fullLog(t)
	f = &faulty{T: t, log: a, r: r, file: stored(t, a.path, r.dir, r.live)[0]}
	f.copied = filepath.Join(r.dir, f.file.Name+securitylog.PackedSuffix)
	at := time.Now().UTC()
	seedEvents(t, f.file.Path(), Event{ID: "o", Kind: TransitionRejected, Transition: "x", Time: at})
	aside := filepath.Join(t.TempDir(), f.file.Name)
	seedEvents(t, aside, Event{ID: "f", Kind: RequestForwarded, RequestID: "f", Time: at})
	if _, err := pack(t.Context(), aside, r.dir, unboundedArchive); err != nil {
		t.Fatal(err)
	}
	f.pack()
	return a, r, f
}

func TestDamagedFileLeavesItsOutcomeUnknown(t *testing.T) {
	t.Parallel()
	a, r, f := differing(t)
	quietly(t, f.file.Path(), header)
	r.pass()
	a.archive.known.Store(r.known.Load()) // the log's own archiver was stopped
	if p := r.recorded[f.file.Name]; p == nil || p.state != fileUnproven {
		t.Fatalf("the damaged file is remembered as %+v, want state %d", p, fileUnproven)
	}
	look := func(after time.Time) Trace {
		t.Helper()
		traces, err := a.FindTransitions(t.Context(), map[string]TransitionMatch{"x": {Kind: TransitionRejected, After: after}})
		if err != nil {
			t.Fatal(err)
		}
		return traces["x"]
	}
	if got := look(time.Time{}); got != TraceUnknown {
		t.Errorf("trace %d of the outcome in the damaged file, want %d", got, TraceUnknown)
	}
	if got := look(f.file.Rotated); got != TraceAbsent {
		t.Errorf("trace %d of an outcome recorded after that file, want %d", got, TraceAbsent)
	}
	// The file can be read again before the archiver looks at it again.
	quietly(t, f.file.Path(), header)
	if got := look(time.Time{}); got != TraceFound {
		t.Errorf("trace %d of the outcome in the repaired file, want %d", got, TraceFound)
	}
}

// A start reads no history that the damaged file may contradict.
func TestStartReadsOnlyPastAnUnprovenFile(t *testing.T) {
	t.Parallel()
	a, r, f := differing(t)
	quietly(t, f.file.Path(), header)
	files, history, err := startFiles(a.path, r.dir)
	if err != nil {
		t.Fatal(err)
	}
	same := func(other securitylog.File) bool { return other.Plain() == f.file.Plain() }
	if at := slices.IndexFunc(files, same); at != 0 || !files[0].Archived || len(history) != len(files)-1 || slices.ContainsFunc(history, same) {
		t.Errorf("listed %v, history %v; want the archived file first, and the history after it", files, history)
	}
}
