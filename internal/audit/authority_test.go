// What a start and a lookup conclude from a log that is damaged, cut or incomplete.
package audit

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// reopen starts the log at path, as a gateway does, and returns it with the
// requests whose outcome the start calls unknown and the counts that it reports,
// nil after a clean stop.
func reopen(t *testing.T, path string) (a *AuditLog, unknown []string, counts map[string]uint64) {
	t.Helper()
	a = OpenAudit(path, Settings{Append: true, MaxBytes: DefaultAuditBytes, MaxFiles: 8, OutcomeWindow: time.Minute})
	if err := a.OpenErr(); err != nil {
		t.Fatal(err)
	}
	closeLog(t, a)
	for line := range bytes.Lines(readBytes(t, path)) {
		var e Event
		if json.Unmarshal(line, &e) != nil {
			continue // the damage of a test
		}
		switch e.Kind {
		case RequestUnknown:
			unknown = append(unknown, e.RequestID)
		case "audit.reconciled":
			counts = e.Counts
		}
	}
	return a, unknown, counts
}

// traced looks up the committed transitions id.
func traced(t *testing.T, a *AuditLog, id ...string) []Trace {
	t.Helper()
	wanted := map[string]TransitionMatch{}
	for _, id := range id {
		wanted[id] = TransitionMatch{Kind: TransitionCommitted}
	}
	got, err := a.FindTransitions(t.Context(), wanted)
	if err != nil {
		t.Fatal(err)
	}
	var traces []Trace
	for _, id := range id {
		traces = append(traces, got[id])
	}
	return traces
}

func altered(t *testing.T, content []byte, old, changed string) []byte {
	t.Helper()
	out := bytes.Replace(content, []byte(old), []byte(changed), 1)
	if bytes.Equal(out, content) {
		t.Fatalf("no %s to change", old)
	}
	return out
}

// The run goes on whole in the next file, and is no evidence there any more.
func TestBrokenRunAuthority(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(9)
	l.Batch(audittest.Admitted("old"))
	l.Batch(audittest.Committed("bad"))
	l.Rotate()
	l.Batch(audittest.Committed("later"), audittest.Admitted("new"))
	l.Files[0].Content = altered(t, l.Files[0].Content, "bad", "mad")
	path := l.Save(t)
	a, unknown, counts := reopen(t, path)
	if unknown != nil || counts["unreadable"] != 6 {
		t.Errorf("the start calls %v unknown and reports %v, want none and 6 unreadable", unknown, counts)
	}
	if got := traced(t, a, "later", "absent"); !slices.Equal(got, []Trace{TraceUnknown, TraceUnknown}) {
		t.Errorf("traces %v, want unknown", got)
	}
}

// Only a file from before the event can be ruled out.
func TestBreakBeforeTheEvent(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(9)
	l.Batch(audittest.Committed("bad"))
	old := l.Rotate()
	l.Run(9)
	l.Batch(audittest.Committed("found"))
	l.Files[0].Content = altered(t, old.Content, "bad", "mad")
	path := l.Save(t)
	rotation, _ := securitylog.Parse(old.Name, path)
	a, _, _ := reopen(t, path)
	committed := func(after time.Time) TransitionMatch {
		return TransitionMatch{Kind: TransitionCommitted, After: after}
	}
	got, err := a.FindTransitions(t.Context(), map[string]TransitionMatch{
		"found": committed(time.Time{}), "any": committed(time.Time{}),
		"during": committed(rotation.Rotated.Add(-1)), "after": committed(rotation.Rotated),
	})
	want := map[string]Trace{"found": TraceFound, "any": TraceUnknown, "during": TraceUnknown, "after": TraceAbsent}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("traces %v, %v, want %v", got, err, want)
	}
}

// An event of a cut batch was never confirmed, so it is not there.
func TestIncompleteAuthority(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(9)
	l.Batch(audittest.Admitted("open"))
	l.Open(audittest.Forwarded("open"), audittest.Committed("void"))
	a, unknown, _ := reopen(t, l.Save(t))
	if !slices.Equal(unknown, []string{"open"}) {
		t.Errorf("unknown outcomes %v, want that of open", unknown)
	}
	if got := traced(t, a, "void"); got[0] != TraceAbsent {
		t.Errorf("trace %v, want absent", got)
	}
}

// Lines of a schema without trailers keep their meaning after a damaged one,
// which can hold only what is missing from the lines before it.
func TestLegacyAfterDamage(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(8)
	l.Open(audittest.Admitted("before"))
	l.Raw("damaged\n")
	l.Open(audittest.Admitted("after"), audittest.Committed("found"))
	a, unknown, counts := reopen(t, l.Save(t))
	if !slices.Equal(unknown, []string{"after"}) || counts["unreadable"] != 1 {
		t.Errorf("unknown outcomes %v and counts %v, want that of after and one unreadable", unknown, counts)
	}
	if got := traced(t, a, "found", "absent"); !slices.Equal(got, []Trace{TraceFound, TraceUnknown}) {
		t.Errorf("traces %v, want found and unknown", got)
	}
}

// A start reads back to the outcome window. What is damaged or missing before it
// changes nothing, and what is within it can hold an outcome.
func TestStartReadsTheWindow(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		pause      int64 // milliseconds before the last file
		content    []byte
		unknown    []string
		unreadable uint64
	}{
		"damaged long ago": {pause: 120_000, content: []byte("damaged\n"), unknown: []string{"last"}},
		"missing long ago": {pause: 120_000, unknown: []string{"last"}},
		"damaged":          {content: []byte("damaged\n"), unknown: []string{"middle", "last"}, unreadable: 1},
		"missing":          {unknown: []string{"middle", "last"}, unreadable: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := audittest.NewLog(9)
			l.Batch(audittest.Admitted("first"))
			l.Rotate()
			l.Batch(audittest.Admitted("middle"))
			l.Rotate()
			l.Seq += tc.pause
			l.Batch(audittest.Admitted("last"))
			l.Files[0].Content = tc.content
			if tc.content == nil {
				l.Files = l.Files[1:]
			}
			_, unknown, counts := reopen(t, l.Save(t))
			if !slices.Equal(unknown, tc.unknown) || counts["unreadable"] != tc.unreadable {
				t.Errorf("unknown outcomes %v and counts %v, want %v and %d unreadable", unknown, counts, tc.unknown, tc.unreadable)
			}
		})
	}
}

// A missing file hides outcomes and events. The file after it stands by itself:
// what it holds is proven, and admitted after what is missing.
func TestMissingFile(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(9)
	l.Signed = true
	l.Batch(audittest.Admitted("before"), audittest.Committed("first"))
	l.Rotate()
	l.Batch(audittest.Committed("missing"))
	gap := l.Rotate()
	l.Batch(audittest.Admitted("after"), audittest.Committed("last"))
	l.Files = l.Files[:1]
	path := l.Save(t)
	a, unknown, counts := reopen(t, path)
	if !slices.Equal(unknown, []string{"after"}) || counts["unreadable"] != 1 {
		t.Errorf("unknown outcomes %v and counts %v, want that of after and one unreadable", unknown, counts)
	}
	if got := traced(t, a, "first", "missing", "last"); !slices.Equal(got, []Trace{TraceFound, TraceUnknown, TraceFound}) {
		t.Errorf("traces %v, want found, unknown and found", got)
	}
	// The tombstone tells that the file was evicted: its events are gone, not hidden.
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), gap.Name+evictedSuffix), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := traced(t, a, "missing"); got[0] != TraceAbsent {
		t.Errorf("trace %v after the eviction, want absent", got)
	}
}
