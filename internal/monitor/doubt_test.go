// A search while the log replaces a file and no record names it yet.

package monitor

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

func TestSearchLeavesOutAFileInDoubt(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(audit.EventSchema)
	admit(l, "ab", "a")
	suspect := l.Batch(outcome("b")...)
	old := l.Rotate()
	l.Run(audit.EventSchema)
	path := l.Save(t)
	first, err := headOf(filepath.Join(filepath.Dir(path), old.Name))
	if err != nil {
		t.Fatal(err)
	}
	for name, start := range map[string]*Cursor{"from the newest": nil, "from the file": {File: old.Name, First: first.ID, Offset: -1}} {
		w := folderWalk(path, "")
		list := w.snapshot
		w.snapshot = func(read func(audit.Snapshot) error) error {
			return list(func(s audit.Snapshot) error {
				s.Doubts = []audit.Doubt{{File: old.Name, Reason: "sync_failed", End: suspect.Start}}
				return read(s)
			})
		}
		result, err := w.search(t.Context(), start, Query{}, 100, PageScan)
		if err != nil {
			t.Fatal(err)
		}
		if got := lettersOf(result); !slices.Equal(got, []string{"a"}) {
			t.Errorf("%s: requests %v, want a", name, got)
		}
	}
}
