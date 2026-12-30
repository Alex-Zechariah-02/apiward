// Recovery records that contradict the log: what the gateway reports of them, what they
// leave unproven, and the new file in which the log goes on.

package audit

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

// selfNamed is a log whose active file starts with a recovery record that names this
// file, as an older version could write it. It takes what follows out of the log.
func selfNamed() *audittest.Log {
	l := audittest.NewLog(9)
	l.Batch(audittest.Committed("kept"))
	l.Rotate()
	l.Run(9)
	l.Batch(audittest.Replaced(reasonRotation, audittest.Active, 0))
	l.Batch(audittest.Admitted("first"), audittest.Admitted("ended"), audittest.Committed("void"))
	l.Batch(audittest.Forwarded("ended"), audittest.Admitted("second"))
	return l
}

// noRange is a log whose last batch is a recovery record without a usable range.
func noRange() *audittest.Log {
	l := audittest.NewLog(9)
	l.Batch(audittest.Committed("kept"))
	old := l.Rotate()
	l.Batch(audittest.Admitted("first"))
	l.Batch(audittest.Replaced("later_reason", old.Name, 7))
	return l
}

func TestConflictNamesWhatItAffects(t *testing.T) {
	// Serial: temporarily owns the process-wide default logger.
	var output bytes.Buffer
	previous := slog.Default()
	Flush(time.Minute)
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	type line struct {
		Msg, File, Reason, First      string
		Offset, Requests, Transitions int
	}
	named := selfNamed()
	unranged := noRange()
	for name, tc := range map[string]struct {
		log  *audittest.Log
		want line
	}{
		"its own file":    {named, line{File: audittest.Active, Reason: conflictOrder, First: "first", Requests: 2}},
		"no usable range": {unranged, line{File: unranged.Files[0].Name, Reason: conflictRecord, First: "first", Offset: 7, Requests: 1}},
	} {
		t.Run(name, func(t *testing.T) {
			output.Reset()
			a, _, _ := reopen(t, tc.log.Save(t))
			traced(t, a, "kept", "none", "absent")
			Flush(time.Minute)
			var got []line
			for text := range bytes.Lines(output.Bytes()) {
				var l line
				if err := json.Unmarshal(text, &l); err != nil {
					t.Fatal(err)
				}
				got = append(got, l)
			}
			files := rotated(t, a.path)
			sealed := filepath.Base(files[len(files)-1])
			history, evidence := tc.want, tc.want
			if evidence.File == audittest.Active {
				evidence.File = sealed // its name by the time of the lookup
			}
			history.Msg = "incomplete audit history"
			evidence.Msg, evidence.Requests, evidence.Transitions, evidence.First = "incomplete transition evidence", 0, 2, "absent"
			for _, want := range []line{history, evidence} {
				if !slices.Contains(got, want) {
					t.Errorf("the gateway printed %+v, want %+v among them", got, want)
				}
			}
			if !slices.ContainsFunc(got, func(l line) bool {
				return l.Msg == "audit file set aside: its recovery records contradict it" && l.File == sealed
			}) {
				t.Errorf("the gateway printed %+v, want the file that it set aside", got)
			}
		})
	}
}

// What follows a conflict in its file could be left out by a reader, so the log goes on in
// a new file. There a reader finds what the gateway saves, and the old bytes stay.
func TestConflictInTheActiveFileSealsIt(t *testing.T) {
	t.Parallel()
	closed, cut := selfNamed(), selfNamed()
	closed.Batch(audittest.Closed())
	cut.Raw("{")
	for name, tc := range map[string]struct {
		log    *audittest.Log
		window time.Duration
		want   []string
	}{
		"unclean stop":    {selfNamed(), time.Minute, []string{KindRotated, KindReconciled}},
		"clean stop":      {closed, time.Minute, []string{KindRotated, KindReconciled}},
		"no look back":    {closed, 0, []string{KindRotated}},
		"cut record":      {cut, time.Minute, []string{KindRotated, KindRecovered, KindReconciled}},
		"no usable range": {noRange(), time.Minute, []string{KindRotated, KindReconciled}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := tc.log.Save(t)
			a := openTest(t, path, Settings{OutcomeWindow: tc.window}, nil, true)
			closeLog(t, a)
			for _, e := range []Event{{Kind: RequestAdmitted, RequestID: "after"}, {Kind: TransitionCommitted, Transition: "new"}} {
				if err := a.Commit(t.Context(), e); err != nil {
					t.Fatal(err)
				}
			}
			files := rotated(t, a.path)
			if len(files) != 2 || !bytes.Equal(readBytes(t, files[len(files)-1]), tc.log.Content()) {
				t.Fatalf("rotated files %v, want the contested one with its bytes as the second", files)
			}
			got := records(t, a.path)
			if want := append(tc.want, RequestAdmitted, TransitionCommitted); !slices.Equal(kinds(got), want) || got[0].File != filepath.Base(files[1]) {
				t.Fatalf("the new file holds %+v, want %v after %s", got, want, files[1])
			}
			if name == "cut record" && (got[1].File != filepath.Base(files[1]) || got[1].Offset != tc.log.Size()-1) {
				t.Errorf("the cut record is named as %+v, want its place in %s", got[1], files[1])
			}
			next, unknown, _ := reopen(t, crashed(t, a.path))
			if trace := traced(t, next, "new"); !slices.Equal(unknown, []string{"after"}) || trace[0] != TraceFound {
				t.Errorf("after a crash: unknown outcomes %v and trace %v, want that of the admission and the event", unknown, trace)
			}
			if files := rotated(t, next.path); len(files) != 2 {
				t.Errorf("the next start left %v, want no other file set aside", files)
			}
		})
	}
}

// crashed copies the files of the log at path as they are now to a new folder.
func crashed(t *testing.T, path string) string {
	t.Helper()
	dir := t.TempDir()
	names, err := filepath.Glob(filepath.Join(filepath.Dir(path), "*.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(name)), readBytes(t, name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, filepath.Base(path))
}

func TestConflictProvesNoAbsence(t *testing.T) {
	t.Parallel()
	a, unknown, counts := reopen(t, selfNamed().Save(t))
	if len(unknown) != 0 || counts["unreadable"] != 1 {
		t.Errorf("unknown outcomes %v and counts %v, want none and one place that proves nothing", unknown, counts)
	}
	if got, want := traced(t, a, "kept", "void", "none"), []Trace{TraceFound, TraceUnknown, TraceUnknown}; !slices.Equal(got, want) {
		t.Errorf("traces %v, want %v", got, want)
	}
	// The conflict is in a file from before the event of this run.
	got, err := a.FindTransitions(t.Context(), map[string]TransitionMatch{"new": {Kind: TransitionCommitted, After: a.Mark()}, "none": {Kind: TransitionCommitted}})
	if err != nil || got["new"] != TraceAbsent || got["none"] != TraceUnknown {
		t.Errorf("traces %v (%v), want only that of the older event unknown", got, err)
	}
}
