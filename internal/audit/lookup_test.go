// How far a lookup reads, and which of two forms of a file it takes.
package audit

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// A lookup ends with the run that holds the last event it wants, so a damaged
// older file does not keep an outcome open.
func TestLookupEndsWithTheRun(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(9)
	l.Batch(audittest.Committed("old"))
	old := l.Rotate()
	l.Run(9)
	l.Batch(audittest.Closed())
	l.Rotate()
	l.Batch(audittest.Committed("found"))
	l.Files = l.Files[1:]
	path := l.Save(t)
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), old.Name+securitylog.PackedSuffix), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := OpenAudit(path, Settings{Append: true, MaxBytes: DefaultAuditBytes, MaxFiles: 8})
	closeLog(t, a)
	if got := traced(t, a, "found"); got[0] != TraceFound {
		t.Errorf("trace %v, want found", got)
	}
	if got, err := a.FindTransitions(t.Context(), map[string]TransitionMatch{"old": {Kind: TransitionCommitted}}); err == nil {
		t.Errorf("traces %v from a file that cannot be read", got)
	}
}

// Of two forms of a file that agree at their ends, the whole one counts, also
// for the files after it.
func TestLookupTakesTheWholeForm(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(9)
	l.Batch(audittest.Committed("first"))
	l.Rotate()
	for range 40 {
		l.Batch(audittest.Admitted("ends"), audittest.Admitted("alike"))
	}
	l.Batch(audittest.Committed("middle"))
	for range 40 {
		l.Batch(audittest.Admitted("ends"), audittest.Admitted("alike"))
	}
	twice := l.Rotate()
	l.Batch(audittest.Committed("last"))
	l.Rotate()
	a, path, archive := archiving(t, Settings{MaxBytes: 1 << 20, MaxFiles: 8, Append: true})
	shut(t, a) // no pass of the archiver then touches the files
	live := filepath.Join(filepath.Dir(path), twice.Name)
	for place, f := range map[string]audittest.File{filepath.Join(archive, l.Files[0].Name): l.Files[0], live: twice, filepath.Join(filepath.Dir(path), l.Files[2].Name): l.Files[2]} {
		if err := os.WriteFile(place, f.Content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pack(t.Context(), live, archive, unboundedArchive); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(live, altered(t, twice.Content, "middle", "muddle"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := traced(t, a, "first", "middle", "last", "absent"); !slices.Equal(got, []Trace{TraceFound, TraceFound, TraceFound, TraceAbsent}) {
		t.Errorf("traces %v, want found three times and absent", got)
	}
}
