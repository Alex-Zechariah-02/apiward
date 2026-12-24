// Security log searches retried while audited files rotate under them.

package monitor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestSearchLogRepeatsAfterRotation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	writeAuditFile(t, active, 1, 2, "")
	moved := false
	list := func() ([]string, []string, bool, error) {
		files, missing, unlisted, err := LogFiles(active, "")
		if err != nil || moved {
			return files, missing, unlisted, err
		}
		moved = true
		return files, missing, unlisted, rotate(active, 1)
	}
	result, err := searchLog(t.Context(), active, list, nil, Query{}, 100, PageScan)
	if err != nil {
		t.Fatal(err)
	}
	if refs := refsOf(result.Items); !slices.Equal(refs, []string{"2", "1"}) || len(result.Missing) != 0 {
		t.Fatalf("renamed file's requests = %v, missing %v", refs, result.Missing)
	}
}

// A file that cannot be read is reported, not hidden behind the client's
// departure during the same round.
func TestSearchLogReportsDamageAfterCancel(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active, 1, 2, "")
	unreadable := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	list := func() ([]string, []string, bool, error) {
		cancel()
		return []string{unreadable}, nil, false, nil
	}
	if _, err := searchLog(ctx, active, list, nil, Query{}, 100, PageScan); err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("search error %v, want the unreadable file's", err)
	}
}

func TestSearchLogStopsWhenFilesKeepMoving(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	writeAuditFile(t, active, 1, 2, "")
	calls := 0
	list := func() ([]string, []string, bool, error) {
		files, missing, unlisted, err := LogFiles(active, "")
		if err != nil {
			return nil, nil, false, err
		}
		calls++
		// rotate's marker keeps one event ID; a fresh one keeps the file moving.
		name := fmt.Sprintf("audit.log.%d", calls)
		if err := os.Rename(active, filepath.Join(dir, name)); err != nil {
			return nil, nil, false, err
		}
		marker := fmt.Sprintf(`{"event_id":"moved-%d","kind":"audit.rotated","file":"%s"}`, calls, name) + "\n"
		if err := os.WriteFile(active, []byte(marker), 0o600); err != nil {
			return nil, nil, false, err
		}
		return files, missing, unlisted, nil
	}
	result, err := searchLog(t.Context(), active, list, nil, Query{}, 100, PageScan)
	if !errors.Is(err, errRotating) || calls != maxListings {
		t.Fatalf("files moving at every listing: %+v, %v after %d listings", result, err, calls)
	}
}

func TestSearchLogSharesItsReadBudget(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	writeAuditFile(t, active+".1", 1, 20, "")
	writeAuditFile(t, active, 21, 22, "")
	older, err := os.Stat(active + ".1")
	if err != nil {
		t.Fatal(err)
	}
	live, err := os.Stat(active)
	if err != nil {
		t.Fatal(err)
	}
	scan := live.Size() + older.Size()*3/2
	moved := false
	list := func() ([]string, []string, bool, error) {
		files, missing, unlisted, err := LogFiles(active, "")
		if err != nil || moved {
			return files, missing, unlisted, err
		}
		moved = true
		return files, missing, unlisted, rotate(active, 2)
	}
	result, err := searchLog(t.Context(), active, list, nil, Query{}, 100, scan)
	if err != nil {
		t.Fatal(err)
	}
	if result.Next == nil || len(result.Items) >= 22 {
		t.Fatalf("one budget over the rounds: next %+v, requests %v", result.Next, refsOf(result.Items))
	}
}

// A round that spent the whole budget and is discarded ends the search with an
// error, never with an empty page and the cursor it started from.
func TestSearchLogStopsWithoutBudget(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active, 1, 2, "")
	list := func() ([]string, []string, bool, error) {
		files, missing, unlisted, err := LogFiles(active, "")
		return files, missing, unlisted, errors.Join(err, rotate(active, 1))
	}
	if result, err := searchLog(t.Context(), active, list, nil, Query{}, 100, 1); !errors.Is(err, errRotating) {
		t.Fatalf("no budget left: %+v, %v", result, err)
	}
}

// A discarded round that leaves a byte or two of budget can bring back the
// cursor the search started from; that answer would repeat forever, so a
// repeated round whose cursor did not move ends with errRotating.
func TestSearchLogStopsWhenTheCursorStays(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	writeAuditFile(t, active+".1", 1, 2, "")
	writeAuditFile(t, active, 3, 4, "")
	first, err := Search(t.Context(), []string{active + ".1"}, nil, Query{}, 1, PageScan)
	if err != nil || first.Next == nil {
		t.Fatalf("first page: %+v, %v", first.Next, err)
	}
	moved := false
	list := func() ([]string, []string, bool, error) {
		files, missing, unlisted, err := LogFiles(active, "")
		if err != nil || moved {
			return files, missing, unlisted, err
		}
		moved = true
		return files, missing, unlisted, rotate(active, 2)
	}
	result, err := searchLog(t.Context(), active, list, first.Next, Query{}, 100, first.Next.Offset+1)
	if !errors.Is(err, errRotating) {
		t.Fatalf("repeated round with a stationary cursor: %+v, %v", result, err)
	}
}

// A log without an active file, as while its disk is full, still answers from
// the rotated files and names the active one as missing.
func TestSearchLogAnswersWithoutActiveFile(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active+".1", 1, 2, "")
	result, err := SearchLog(t.Context(), active, "", nil, Query{}, 100, PageScan)
	if err != nil {
		t.Fatal(err)
	}
	if refs := refsOf(result.Items); !slices.Equal(refs, []string{"2", "1"}) || !slices.Equal(result.Missing, []string{"audit.log"}) {
		t.Fatalf("requests %v, missing %v", refs, result.Missing)
	}
}

func TestSearchLogFollowsAMovedFile(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		start   *Cursor
		removed bool
		silent  bool // no later listing names the removed file
		want    []string
		missing []string
	}{
		{name: "page", want: []string{"4", "3", "2", "1"}},
		{name: "cursor", start: &Cursor{File: "audit.log.1", First: "e-1", Offset: -1}, want: []string{"2", "1"}},
		{name: "removed", removed: true, want: []string{"4", "3"}, missing: []string{"audit.log.1"}},
		{name: "lost", removed: true, silent: true, want: []string{"4", "3"}, missing: []string{"audit.log.1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			moved := filepath.Join(t.TempDir(), "audit.log.1")
			active := filepath.Join(dir, "audit.log")
			writeAuditFile(t, active+".1", 1, 2, "")
			writeAuditFile(t, active, 3, 4, "")
			calls := 0
			list := func() ([]string, []string, bool, error) {
				calls++
				if calls > 1 {
					if tc.silent {
						return []string{active}, nil, false, nil
					}
					if tc.removed {
						return []string{active}, []string{"audit.log.1"}, false, nil
					}
					return []string{active, moved}, nil, false, nil
				}
				var err error
				if tc.removed {
					err = os.Remove(active + ".1")
				} else {
					err = os.Rename(active+".1", moved)
				}
				if err != nil {
					return nil, nil, false, err
				}
				return []string{active, active + ".1"}, nil, false, nil
			}
			result, err := searchLog(t.Context(), active, list, tc.start, Query{}, 100, PageScan)
			if err != nil {
				t.Fatal(err)
			}
			if refs := refsOf(result.Items); !slices.Equal(refs, tc.want) || !slices.Equal(result.Missing, tc.missing) {
				t.Fatalf("requests %v, missing %v; want %v, missing %v", refs, result.Missing, tc.want, tc.missing)
			}
			if calls != 2 {
				t.Fatalf("listings %d, want 2", calls)
			}
		})
	}
}
