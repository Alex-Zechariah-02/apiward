// Searches while the archive's disk is away, and while files leave it.

package monitor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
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

// settle closes log, which waits for its archiver to end, so that the test alone
// touches the archive from then on. A closed log can still be searched.
func settle(t *testing.T, log *audit.AuditLog) {
	t.Helper()
	if err := log.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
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
		empty func(t *testing.T, archive string) error
		away  bool
	}{
		"another folder": {empty: func(_ *testing.T, archive string) error { return swap(archive) }, away: true},
		"another disk with the same names": {empty: func(t *testing.T, archive string) error {
			err := swap(archive)
			writeAuditFile(t, filepath.Join(archive, "audit.log.1"), 11, 12, "")
			writeAuditFile(t, filepath.Join(archive, "audit.log.2"), 13, 14, "")
			return err
		}, away: true},
		"files removed": {empty: func(_ *testing.T, archive string) error {
			return errors.Join(os.Remove(filepath.Join(archive, "audit.log.1")), os.Remove(filepath.Join(archive, "audit.log.2")))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			open, archive := awayLog(t)
			log := open()
			settle(t, log)
			ctx := &pausedContext{Context: t.Context(), act: func() {
				if err := tc.empty(t, archive); err != nil {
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
			if refs := refsOf(result.Items); !slices.Equal(refs, []string{"6", "5"}) {
				t.Errorf("requests %v, want those of the active file", refs)
			}
		})
	}
}

// The archive's disk changes between a listing and the opening of a listed file: the
// search says so and keeps what it has.
func TestSearchSaysTheDiskChanged(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
	if err := os.Mkdir(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	archived := filepath.Join(archive, "audit.log.1")
	writeAuditFile(t, archived, 1, 2, "")
	writeAuditFile(t, active, 5, 6, "")
	unproven := func(f securitylog.File) (audit.LogReader, error) {
		if f.Archived {
			return nil, securitylog.ErrAway
		}
		return byPath(f)
	}
	w := folderWalk(active, archive)
	w.open = unproven
	result, err := w.search(t.Context(), nil, Query{}, 100, PageScan)
	if err != nil || !result.Unlisted || !slices.Equal(result.Missing, []string{"audit.log.1"}) || !slices.Equal(refsOf(result.Items), []string{"6", "5"}) {
		t.Errorf("requests %v, missing %v, unlisted %t (%v); want 6 and 5, audit.log.1 missing and the archive away", refsOf(result.Items), result.Missing, result.Unlisted, err)
	}

	w = folderWalk(active, archive)
	stopped, err := w.search(t.Context(), nil, Query{}, 3, PageScan)
	if err != nil || stopped.Next == nil {
		t.Fatalf("next %v (%v), want a stopped search", stopped.Next, err)
	}
	next := *stopped.Next
	replacePacked(t, archived)
	w.open = unproven
	if err := w.renew(&stopped); err != nil || !stopped.Unlisted || stopped.Next == nil || *stopped.Next != next {
		t.Errorf("next %+v, unlisted %t (%v); want %+v and the archive away", stopped.Next, stopped.Unlisted, err, next)
	}
}

// The archive goes away during a page over more files than one page opens: the page
// lists the log once, stops at its file limit and names where to go on.
func TestPageOverAnAwayArchiveIsBounded(t *testing.T) {
	t.Parallel()
	const count = maxFiles + 40
	dir := t.TempDir()
	active, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
	if err := os.Mkdir(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	for n := range count {
		writeAuditFile(t, filepath.Join(archive, fmt.Sprintf("audit.log.%d", n+1)), n+1, n+1, "")
	}
	writeAuditFile(t, active, count+1, count+1, "")
	w := folderWalk(active, archive)
	list, listings := w.snapshot, 0
	w.snapshot = func(read func(audit.Snapshot) error) error { listings++; return list(read) }
	tries := 0
	w.open = func(securitylog.File) (audit.LogReader, error) { tries++; return nil, securitylog.ErrAway }
	first, err := w.search(t.Context(), nil, Query{}, ExportRows, ExportScan)
	if err != nil || !first.Unlisted || len(first.Missing) != maxFiles-1 || first.Next == nil {
		t.Fatalf("%d files missing, next %+v, unlisted %t (%v); want %d, a cursor and the archive away", len(first.Missing), first.Next, first.Unlisted, err, maxFiles-1)
	}
	if listings != 1 || tries > maxFiles {
		t.Errorf("%d listings and %d opens, want 1 and at most %d", listings, tries, maxFiles)
	}
	found, next := refsOf(first.Items), first.Next
	for next != nil {
		page, err := folderWalk(active, archive).search(t.Context(), next, Query{}, ExportRows, ExportScan)
		if err != nil {
			t.Fatal(err)
		}
		found, next = append(found, refsOf(page.Items)...), page.Next
	}
	if len(found) != count+1 || len(slices.Compact(slices.Sorted(slices.Values(found)))) != count+1 {
		t.Errorf("%d requests with the archive back, want each of %d once", len(found), count+1)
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
