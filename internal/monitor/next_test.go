// The cursor of a stopped search when files went, or moved, before the answer.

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

// Three files, each with two requests; the search stops in or before one of
// them, then the files change as act says.
func TestCursorNamesRemainingFile(t *testing.T) {
	t.Parallel()
	remove := func(suffixes ...string) func(*testing.T, string) {
		return func(t *testing.T, active string) {
			for _, suffix := range suffixes {
				if err := os.Remove(active + suffix); err != nil {
					t.Error(err)
				}
			}
		}
	}
	// evict removes a file as the log does while older files remain.
	evict := func(suffix string) func(*testing.T, string) {
		return func(t *testing.T, active string) {
			remove(suffix)(t, active)
			if err := os.WriteFile(active+suffix+".evicted", nil, 0o600); err != nil {
				t.Error(err)
			}
		}
	}
	// replace has a new active file follow the one that became audit.log.3.
	replace := func(t *testing.T, active string) {
		writeAuditFile(t, active, 7, 8, "")
		prependMarker(t, active, "audit.log.3")
	}
	for name, tc := range map[string]struct {
		limit   int // stops the search in a file
		scan    int64
		act     func(t *testing.T, active string)
		next    string // the file the cursor names, "" for no cursor
		missing []string
		rest    []string // what the search from the cursor finds
	}{
		"nothing went":   {limit: 1, scan: PageScan, act: remove(), next: "audit.log", rest: []string{"5", "4", "3", "2", "1"}},
		"next file went": {limit: 100, scan: 1, act: remove(".2"), next: "audit.log.1", missing: []string{"audit.log.2"}, rest: []string{"2", "1"}},
		// Nothing names the file before the oldest one left.
		"every older one":      {limit: 100, scan: 1, act: remove(".2", ".1")},
		"file read in went":    {limit: 3, scan: PageScan, act: remove(".2"), next: "audit.log.1", missing: []string{"audit.log.2"}, rest: []string{"2", "1"}},
		"only newer left":      {limit: 5, scan: PageScan, act: remove(".1")},
		"next file evicted":    {limit: 100, scan: 1, act: evict(".2"), next: "audit.log.1", rest: []string{"2", "1"}},
		"file read in evicted": {limit: 3, scan: PageScan, act: evict(".2"), next: "audit.log.1", rest: []string{"2", "1"}},
		"rotated meanwhile": {limit: 1, scan: PageScan, act: func(t *testing.T, active string) {
			if err := os.Rename(active, active+".3"); err != nil {
				t.Error(err)
			}
			replace(t, active)
		}, next: "audit.log", rest: []string{"5", "4", "3", "2", "1"}},
		"active removed":      {limit: 1, scan: PageScan, act: remove(""), next: "audit.log.2", missing: []string{"audit.log"}, rest: []string{"4", "3", "2", "1"}},
		"rotated and removed": {limit: 1, scan: PageScan, act: replace, next: "audit.log.2", missing: []string{"audit.log.3"}, rest: []string{"4", "3", "2", "1"}},
		"rotated and evicted": {limit: 1, scan: PageScan, act: func(t *testing.T, active string) {
			replace(t, active)
			if err := os.WriteFile(active+".3.evicted", nil, 0o600); err != nil {
				t.Error(err)
			}
		}, next: "audit.log.2", rest: []string{"4", "3", "2", "1"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			active := filepath.Join(t.TempDir(), "audit.log")
			writeAuditFile(t, active+".1", 1, 2, "")
			writeAuditFile(t, active+".2", 3, 4, "")
			writeAuditFile(t, active, 5, 6, "")
			prependMarker(t, active+".2", "audit.log.1")
			prependMarker(t, active, "audit.log.2")
			s, err := snapshotOf(active, active+".2", active+".1")
			if err != nil {
				t.Fatal(err)
			}
			scan := tc.scan
			if scan == 1 {
				// Just the active file, so the hold ends with the file after it.
				info, err := os.Stat(active)
				if err != nil {
					t.Fatal(err)
				}
				scan = info.Size()
			}
			files, missing, err := hold(s, nil, scan)
			if err != nil {
				t.Fatal(err)
			}
			h := &held{files: files, listed: s.Files}
			result, err := search(t.Context(), h, nil, Query{}, tc.limit, scan)
			if err := errors.Join(err, h.err, closeFiles(h.files)); err != nil || result.Next == nil {
				t.Fatalf("next %v (%v), want a stopped search", result.Next, err)
			}
			result.Missing = missing
			tc.act(t, active)
			paths := []string{active}
			for _, suffix := range []string{".3", ".2", ".1"} {
				if _, err := os.Lstat(active + suffix); err == nil {
					paths = append(paths, active+suffix)
				}
			}
			now, err := snapshotOf(paths...)
			if err != nil {
				t.Fatal(err)
			}
			if now.Evicted, err = audit.Tombstones(active); err != nil {
				t.Fatal(err)
			}
			err = h.renew(now, &result)
			if now.Active != nil {
				err = errors.Join(err, now.Active.Close())
			}
			if err != nil {
				t.Fatal(err)
			}
			next := ""
			if result.Next != nil {
				next = result.Next.File
			}
			if next != tc.next || !slices.Equal(result.Missing, tc.missing) {
				t.Fatalf("next %q, missing %v; want %q and %v", next, result.Missing, tc.next, tc.missing)
			}
			if result.Next == nil {
				return
			}
			rest, err := searchPaths(t.Context(), paths, result.Next, Query{}, 100, PageScan)
			if refs := refsOf(rest.Items); err != nil || !slices.Equal(refs, tc.rest) {
				t.Fatalf("from the cursor: requests %v (%v), want %v", refs, err, tc.rest)
			}
		})
	}
}

// Files that cannot be read again after the scan do not lose the requests
// found: the answer keeps them and a cursor, so it is not complete.
func TestSearchKeepsRequestsBesideDamagedFile(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		damaged string // the file that is not gzip when the scan has ended
		next    string
		stale   bool
	}{
		"oldest file": {damaged: "audit.log.1.gz", next: "audit.log.1.gz"},
		"newer file":  {damaged: "audit.log.3.gz", next: "audit.log.2", stale: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			archive := filepath.Join(dir, "archive")
			log := audit.OpenAudit(filepath.Join(dir, "audit.log"), audit.Settings{MaxBytes: 1 << 20, MaxFiles: 4, Append: true, Storage: audit.Storage{Archive: archive}})
			t.Cleanup(func() {
				if err := log.Close(context.Background()); err != nil {
					t.Error(err)
				}
			})
			// The scan pauses in the active file, so that file must hold a record.
			if err := log.Commit(t.Context(), audit.Event{Kind: audit.RequestAdmitted}); err != nil {
				t.Fatal(err)
			}
			writeAuditFile(t, filepath.Join(archive, "audit.log.1"), 1, 2, "")
			writeAuditFile(t, filepath.Join(archive, "audit.log.2"), 3, 4, "")
			ctx := &pausedContext{Context: t.Context(), act: func() {
				err := errors.Join(os.Rename(filepath.Join(archive, "audit.log.2"), filepath.Join(dir, "moved")),
					os.Rename(filepath.Join(archive, "audit.log.1"), filepath.Join(dir, "first")),
					os.WriteFile(filepath.Join(archive, tc.damaged), []byte("not gzip"), 0o600))
				if tc.damaged != "audit.log.1.gz" {
					err = errors.Join(err, os.Rename(filepath.Join(dir, "first"), filepath.Join(archive, "audit.log.1")))
				}
				if err != nil {
					t.Error(err)
				}
			}}
			// The first match ends the search in audit.log.2.
			result, err := SearchLog(ctx, log, nil, Query{}, 1, PageScan)
			if err != nil {
				t.Fatal(err)
			}
			if refs := refsOf(result.Items); !slices.Equal(refs, []string{"4"}) || result.Next == nil || result.Next.File != tc.next {
				t.Fatalf("requests %v, next %+v; want 4 and a cursor to %s", refs, result.Next, tc.next)
			}
			if stale := result.Stale != nil; stale != tc.stale {
				t.Fatalf("files not read again: %v, want %t", result.Stale, tc.stale)
			}
		})
	}
}
