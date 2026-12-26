// A page that goes on proves its file again when it opens it to read, and names a
// damaged file whose records it may lack.

package monitor

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestResumedPageReadsTheFileItProved(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(t *testing.T, active, file string)
		gone   bool
	}{
		"moved": {change: func(t *testing.T, active, file string) {
			if err := os.Rename(file, active+".1"); err != nil {
				t.Error(err)
			}
		}},
		"replaced": {gone: true, change: func(t *testing.T, _, file string) { writeAuditFile(t, file, 3, 4, "") }},
		"deleted": {gone: true, change: func(t *testing.T, _, file string) {
			if err := os.Remove(file); err != nil {
				t.Error(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			active, archive, next := unreadPage(t, func(file string) { writeAuditFile(t, file, 1, 2, "") })
			file := filepath.Join(archive, "audit.log.1")
			w := folderWalk(active, archive)
			opens := 0
			w.open = func(f securitylog.File) (audit.LogReader, error) {
				if opens++; opens == 2 { // the first open proved the cursor's file
					tc.change(t, active, file)
				}
				return byPath(f)
			}
			rest, err := w.search(t.Context(), next, Query{}, 100, PageScan)
			if tc.gone {
				if !errors.Is(err, ErrCursorGone) || len(rest.Items) != 0 {
					t.Errorf("requests %v (%v), want %v", refsOf(rest.Items), err, ErrCursorGone)
				}
				return
			}
			if err != nil || !slices.Equal(refsOf(rest.Items), []string{"2", "1"}) {
				t.Errorf("requests %v (%v), want 2 and 1", refsOf(rest.Items), err)
			}
		})
	}
}

// The file moves, and another one takes its new place after the search has found it there.
func TestMovedFileIsProvedAsItIsRead(t *testing.T) {
	t.Parallel()
	active, archive, next := unreadPage(t, func(file string) { writeAuditFile(t, file, 1, 2, "") })
	file, moved := filepath.Join(archive, "audit.log.1"), active+".1"
	w := folderWalk(active, archive)
	opens := map[string]int{}
	w.open = func(f securitylog.File) (audit.LogReader, error) {
		opens[f.Path()]++
		if f.Path() == file && opens[file] == 2 {
			if err := os.Rename(file, moved); err != nil {
				t.Error(err)
			}
		}
		if f.Path() == moved && opens[moved] == 2 {
			writeAuditFile(t, moved, 3, 4, "")
		}
		return byPath(f)
	}
	rest, err := w.search(t.Context(), next, Query{}, 100, PageScan)
	if opens[moved] < 2 {
		t.Fatalf("the moved file was opened %d times, want 2", opens[moved])
	}
	if !errors.Is(err, ErrCursorGone) || len(rest.Items) != 0 {
		t.Errorf("requests %v (%v), want %v", refsOf(rest.Items), err, ErrCursorGone)
	}
}

func TestSearchNamesAnUnprovenFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
	if err := os.Mkdir(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	writeAuditFile(t, active, 5, 6, "")
	archived := filepath.Join(archive, "audit.log.1")
	writeAuditFile(t, archived, 1, 2, "")
	replacePacked(t, archived)
	if err := os.WriteFile(active+".1"+securitylog.PackedSuffix, []byte("not gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := folderWalk(active, archive).search(t.Context(), nil, Query{}, 100, PageScan)
	if err != nil || !slices.Equal(refsOf(found.Items), []string{"6", "5", "2", "1"}) || !slices.Equal(found.Missing, []string{"audit.log.1"}) {
		t.Errorf("requests %v, missing %v (%v); want all four, and audit.log.1 named", refsOf(found.Items), found.Missing, err)
	}
}
