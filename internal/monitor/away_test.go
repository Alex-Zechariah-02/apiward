// Searches while the archive's disk is away, and while files leave it.

package monitor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

// awayLog opens a log whose archive holds audit.log.1 and audit.log.2 and whose
// active file follows them.
func awayLog(t *testing.T) (open func() *audit.AuditLog, archive string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	archive = filepath.Join(dir, "archive")
	if err := os.Mkdir(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	writeAuditFile(t, filepath.Join(archive, "audit.log.1"), 1, 2, "")
	writeAuditFile(t, filepath.Join(archive, "audit.log.2"), 3, 4, "")
	prependMarker(t, filepath.Join(archive, "audit.log.2"), "audit.log.1")
	writeAuditFile(t, path, 5, 6, "")
	prependMarker(t, path, "audit.log.2")
	return func() *audit.AuditLog {
		log := audit.OpenAudit(path, audit.Settings{MaxBytes: 1 << 20, MaxFiles: 4, Append: true, Storage: audit.Storage{Archive: archive}})
		t.Cleanup(func() {
			if err := log.Close(context.Background()); err != nil {
				t.Error(err)
			}
		})
		return log
	}, archive
}

// swap puts an empty folder at the archive's path.
func swap(archive string) error {
	return errors.Join(os.Rename(archive, archive+"-aside"), os.Mkdir(archive, 0o700))
}

func TestSearchOverAnEmptyMountPoint(t *testing.T) {
	t.Parallel()
	open, archive := awayLog(t)
	first := open()
	if err := first.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := swap(archive); err != nil {
		t.Fatal(err)
	}
	result, err := SearchLog(t.Context(), open(), nil, Query{}, 100, PageScan)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Unlisted || !slices.Equal(result.Missing, []string{"audit.log.2"}) || !slices.Equal(refsOf(result.Items), []string{"6", "5"}) {
		t.Errorf("requests %v, missing %v, unlisted %t; want 6 and 5, audit.log.2 missing and the archive away", refsOf(result.Items), result.Missing, result.Unlisted)
	}
}

// The search has listed both archived files when they go.
func TestArchiveEmptiesDuringASearch(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		empty func(archive string) error
		away  bool
	}{
		"another folder": {empty: swap, away: true},
		"files removed": {empty: func(archive string) error {
			return errors.Join(os.Remove(filepath.Join(archive, "audit.log.1")), os.Remove(filepath.Join(archive, "audit.log.2")))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			open, archive := awayLog(t)
			log := open()
			eventually(t, "the first pass", func() bool { state, _ := log.Archive(); return state.TotalLog > 0 })
			ctx := &pausedContext{Context: t.Context(), act: func() {
				if err := tc.empty(archive); err != nil {
					t.Error(err)
				}
			}}
			result, err := SearchLog(ctx, log, nil, Query{}, 100, PageScan)
			if err != nil {
				t.Fatal(err)
			}
			if want := []string{"audit.log.2", "audit.log.1"}; !slices.Equal(result.Missing, want) || result.Unlisted != tc.away {
				t.Errorf("missing %v, unlisted %t; want %v and %t", result.Missing, result.Unlisted, want, tc.away)
			}
		})
	}
}

// Of two different files with one name, the evicted one is not missing.
func TestEvictedFileOfAPairIsNotMissing(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
	if err := os.Mkdir(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	writeAuditFile(t, active+".1", 1, 2, "")
	writeAuditFile(t, filepath.Join(archive, "audit.log.1"), 3, 4, "")
	writeAuditFile(t, active, 5, 6, "")
	w := folderWalk(active, archive)
	w.evicted("audit.log.1")
	used := ledger{act: func() {
		if err := os.Remove(active + ".1"); err != nil {
			t.Error(err)
		}
	}}
	used.watch(w)
	list := w.snapshot
	w.snapshot = func(read func(audit.Snapshot) error) error {
		return list(func(s audit.Snapshot) error {
			if s.Active != nil {
				s.Active = &counted{LogReader: s.Active, ledger: &used}
			}
			return read(s)
		})
	}
	result, err := w.search(t.Context(), nil, Query{}, 100, PageScan)
	if err != nil || len(result.Missing) != 0 || !slices.Equal(refsOf(result.Items), []string{"6", "5", "4", "3"}) {
		t.Errorf("requests %v, missing %v (%v); want 6 to 3 and none missing", refsOf(result.Items), result.Missing, err)
	}
}
