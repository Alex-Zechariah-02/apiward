// Marks of the log, which order its files without its clock, and the lookups
// that rely on them.

package audit

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// A file that rotates after a mark has a later name, also when the clock was
// set back or moved by less than a name can show.
func TestNamesRisePastTheMark(t *testing.T) {
	t.Parallel()
	a, path, _ := archiving(t, Settings{MaxBytes: 1 << 20, MaxFiles: 8, Append: true})
	shut(t, a) // the writer has ended, so the test names the files
	for _, step := range []time.Duration{-time.Hour, 0, time.Microsecond, time.Second + 400*time.Microsecond, time.Second + 700*time.Microsecond} {
		mark := a.Mark()
		if mark.IsZero() {
			t.Fatal("no mark before the first rotation")
		}
		name, err := a.freeName(mark.Add(step))
		if err != nil {
			t.Fatal(err)
		}
		file, ok := securitylog.Parse(filepath.Base(name), path)
		if !ok || !file.Rotated.After(mark) {
			t.Errorf("clock moved by %v: the file is named %s, not later than %v", step, filepath.Base(name), mark)
		}
		if !a.Mark().Equal(file.Rotated) {
			t.Errorf("mark %v after a rotation to %v", a.Mark(), file.Rotated)
		}
	}
}

// While the archive is away, the marker of the oldest file at hand names the
// first one away. An event that can be in it is unknown, whatever its time
// says after a clock set back, and one that came later is absent.
func TestMarkDecidesWhileTheArchiveIsAway(t *testing.T) {
	t.Parallel()
	a, path, archive := archiving(t, Settings{MaxBytes: 4 << 10, MaxFiles: 64, Append: true})
	closeLog(t, a)
	before := a.Mark()
	if err := a.Commit(t.Context(), Event{Kind: TransitionRejected, Transition: "archived"}); err != nil {
		t.Fatal(err)
	}
	commitUntil(t, a, func() bool { return !a.Mark().Equal(before) })
	waitFor(t, time.Now().Add(20*time.Second), "the move to the archive", func() bool {
		return len(stored(t, path, "", filepath.Dir(path))) == 0 && len(stored(t, path, archive, archive)) > 0
	})
	t.Cleanup(hideArchive(t, archive, true))
	late := time.Now().Add(time.Hour)
	traces, err := a.FindTransitions(t.Context(), map[string]TransitionMatch{
		"archived": {Kind: TransitionRejected, Since: late, After: before},
		"absent":   {Kind: TransitionRejected, Since: before, After: a.Mark()},
	})
	if err != nil || traces["archived"] != TraceUnknown || traces["absent"] != TraceAbsent {
		t.Errorf("traces %v (%v), want archived unknown and absent absent", traces, err)
	}
	// After a restart there is no mark.
	traces, err = a.FindTransitions(t.Context(), map[string]TransitionMatch{"archived": {Kind: TransitionRejected, Since: late}})
	if err != nil || traces["archived"] != TraceUnknown {
		t.Errorf("without a mark: trace %d (%v), want %d", traces["archived"], err, TraceUnknown)
	}
}

// An archive that lists and holds nothing, as a new one after a change of disk,
// proves no more about the file that the marker names.
func TestEmptyArchiveProvesNothing(t *testing.T) {
	t.Parallel()
	a, path, archive := archiving(t, Settings{MaxBytes: 4 << 10, MaxFiles: 64, Append: true})
	closeLog(t, a)
	commitUntil(t, a, func() bool { return len(stored(t, path, archive, archive)) > 0 })
	waitFor(t, time.Now().Add(20*time.Second), "the move to the archive", func() bool { return len(stored(t, path, "", filepath.Dir(path))) == 0 })
	for _, f := range stored(t, path, archive, archive) {
		if err := os.Remove(f.Path()); err != nil {
			t.Fatal(err)
		}
	}
	traces, err := a.FindTransitions(t.Context(), map[string]TransitionMatch{"x": {Kind: TransitionRejected, Since: time.Now().Add(time.Hour)}})
	if err != nil || traces["x"] != TraceUnknown {
		t.Errorf("trace %d (%v), want %d", traces["x"], err, TraceUnknown)
	}
}
