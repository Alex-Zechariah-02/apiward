// Searches whose files rotate, move or go while they run, and what a search
// opens and reads.

package monitor

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

// The files move while the scan is in the active file. One that was evicted is
// passed over as if the eviction came first; one that only went is missing.
func TestHeldFilesOutliveTheirMoves(t *testing.T) {
	t.Parallel()
	archived := func(t *testing.T, active string) error {
		pack(t, active+".1")
		return errors.Join(os.Rename(active+".1.gz", filepath.Join(filepath.Dir(active), "archive", "audit.log.1.gz")), os.Remove(active+".1"))
	}
	for _, tc := range []struct {
		name  string
		start *Cursor
		move  func(t *testing.T, active string) error
		want  []string
		// newest is the newest evicted file, and missing the files named so.
		newest  string
		missing []string
	}{
		{name: "rotated", want: []string{"4", "3", "2", "1"}, move: func(_ *testing.T, active string) error { return rotate(active, 2) }},
		{name: "packed", want: []string{"4", "3", "2", "1"}, move: func(t *testing.T, active string) error {
			pack(t, active+".1")
			return os.Remove(active + ".1")
		}},
		{name: "archived", want: []string{"4", "3", "2", "1"}, move: archived},
		{name: "archived under a cursor", start: &Cursor{File: "audit.log.1", First: "e-1", Offset: -1}, want: []string{"2", "1"}, move: archived},
		{name: "evicted", want: []string{"4", "3"}, newest: "audit.log.1", move: func(_ *testing.T, active string) error { return os.Remove(active + ".1") }},
		{name: "removed", want: []string{"4", "3"}, missing: []string{"audit.log.1"}, move: func(_ *testing.T, active string) error { return os.Remove(active + ".1") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			active, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
			if err := os.Mkdir(archive, 0o700); err != nil {
				t.Fatal(err)
			}
			writeAuditFile(t, active+".1", 1, 2, "")
			writeAuditFile(t, active, 3, 4, "")
			prependMarker(t, active, "audit.log.1")
			w := folderWalk(active, archive)
			w.evicted(tc.newest)
			list, listings := w.snapshot, 0
			w.snapshot = func(read func(audit.Snapshot) error) error {
				err := list(read)
				if listings++; listings == 1 {
					err = errors.Join(err, tc.move(t, active))
				}
				return err
			}
			result, err := w.search(t.Context(), tc.start, Query{}, 100, PageScan)
			if err != nil {
				t.Fatal(err)
			}
			if refs := refsOf(result.Items); !slices.Equal(refs, tc.want) || !slices.Equal(result.Missing, tc.missing) || result.Next != nil {
				t.Fatalf("requests %v, missing %v, next %v; want %v and %v", refs, result.Missing, result.Next, tc.want, tc.missing)
			}
		})
	}
}

// The active file can be listed between its creation and its first record: what comes
// after the listing belongs to a later search.
func TestCursorNamesAFileHeldEmpty(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active+".1", 1, 2, "")
	if err := os.WriteFile(active, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	w := folderWalk(active, "")
	list := w.snapshot
	w.snapshot = func(read func(audit.Snapshot) error) error {
		err := list(read)
		writeAuditFile(t, active, 3, 4, "")
		return err
	}
	first, err := w.search(t.Context(), nil, Query{}, 1, PageScan)
	if err != nil || first.Next == nil || !slices.Equal(refsOf(first.Items), []string{"2"}) {
		t.Fatalf("requests %v, next %v (%v), want 2 and a stopped search", refsOf(first.Items), first.Next, err)
	}
	rest, err := searchPaths(t.Context(), []string{active, active + ".1"}, first.Next, Query{}, 1, PageScan)
	if err != nil || !slices.Equal(refsOf(rest.Items), []string{"1"}) {
		t.Fatalf("after %+v: %v, error %v", first.Next, refsOf(rest.Items), err)
	}
}

// However many files the log keeps, a search opens and reads those that its
// scan reaches; of the one that its cursor names next it reads
// the first record.
func TestHoldOpensOnlyWhatTheScanReaches(t *testing.T) {
	t.Parallel()
	const count = 9 // one digit, so that the packed files are of like size
	for name, tc := range map[string]struct {
		limit  int
		past   int64 // the budget beyond the active file; 0 leaves PageScan
		opened []string
		next   string
		// reads counts those of a whole file: smallReads for one that the scan reaches, and
		// one more for the first record of the one that it stops in or before.
		reads int64
	}{
		"limit in the active file":  {limit: 1, next: "audit.log"},
		"budget of the active file": {limit: 100, past: -1, opened: []string{"audit.log.9.gz"}, next: "audit.log.9.gz", reads: 1},
		"limit in the next file":    {limit: 3, opened: []string{"audit.log.9.gz"}, next: "audit.log.9.gz", reads: smallReads + 1},
		"budget of the next file":   {limit: 100, past: 1, opened: []string{"audit.log.9.gz", "audit.log.8.gz"}, next: "audit.log.8.gz", reads: smallReads + 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, path, size := packedLog(t, count)
			active, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			scan := int64(PageScan)
			if tc.past != 0 {
				scan = smallReads * (active.Size() + max(tc.past, 0)*size)
			}
			var used ledger
			used.watch(w)
			result, err := w.search(t.Context(), nil, Query{}, tc.limit, scan)
			if err != nil || result.Next == nil || result.Next.File != tc.next {
				t.Fatalf("next %+v (%v), want %s", result.Next, err, tc.next)
			}
			if err := w.renew(&result); err != nil {
				t.Fatal(err)
			}
			read := tc.reads * size
			if !slices.Equal(used.opened, tc.opened) || used.bytes != read || used.open != 0 {
				t.Errorf("opened %v, read %d bytes, %d left open; want %v, %d bytes and none", used.opened, used.bytes, used.open, tc.opened, read)
			}
		})
	}
}

// A search whose client left opens no further file.
func TestCancelledSearchOpensNoFurtherFile(t *testing.T) {
	t.Parallel()
	w, _, _ := packedLog(t, 9)
	var used ledger
	used.watch(w)
	ctx, cancel := context.WithCancel(t.Context())
	used.act = cancel // in the first packed file
	_, err := w.search(ctx, nil, Query{}, 100, PageScan)
	if want := []string{"audit.log.9.gz"}; !errors.Is(err, context.Canceled) || !slices.Equal(used.opened, want) || used.open != 0 {
		t.Fatalf("error %v, opened %v, %d left open; want %v, %v and none", err, used.opened, used.open, context.Canceled, want)
	}
}

// A file found missing on one page keeps the last page from passing for a
// complete search.
func TestCursorKeepsAnEarlierGap(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active+".1", 1, 2, "")
	writeAuditFile(t, active, 5, 6, "")
	prependMarker(t, active, "audit.log.2") // which is gone
	first, err := folderWalk(active, "").search(t.Context(), nil, Query{}, 3, PageScan)
	if err != nil || first.Gap || first.Next == nil || !slices.Equal(first.Missing, []string{"audit.log.2"}) {
		t.Fatalf("first page: missing %v, gap %t, next %+v (%v)", first.Missing, first.Gap, first.Next, err)
	}
	last, err := folderWalk(active, "").search(t.Context(), DecodeCursor(EncodeCursor(*first.Next)), Query{}, 100, PageScan)
	if err != nil || !last.Gap || last.Next != nil || len(last.Missing) != 0 {
		t.Fatalf("last page: missing %v, gap %t, next %+v (%v); want an earlier gap", last.Missing, last.Gap, last.Next, err)
	}
}

// Two different files can share a name, one plain and one packed or one in
// each folder: pages of one request reach each request once.
func TestPagesReadBothFilesOfOneName(t *testing.T) {
	t.Parallel()
	for name, live := range map[string]bool{"one folder": false, "two folders": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			active, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
			if err := os.Mkdir(archive, 0o700); err != nil {
				t.Fatal(err)
			}
			first, second := filepath.Join(archive, "audit.log.1"), filepath.Join(archive, "audit.log.1")
			writeAuditFile(t, first, 1, 2, "")
			replacePacked(t, first)
			if live {
				second = active + ".1"
			}
			writeAuditFile(t, second, 3, 4, "")
			if live {
				replacePacked(t, second)
			}
			writeAuditFile(t, active, 5, 6, "")
			got := map[string]int{}
			var next *Cursor
			for range 7 {
				result, err := folderWalk(active, archive).search(t.Context(), next, Query{}, 1, PageScan)
				if err != nil {
					t.Fatal(err)
				}
				for _, ref := range refsOf(result.Items) {
					got[ref]++
				}
				if next = result.Next; next == nil {
					break
				}
			}
			if want := map[string]int{"1": 1, "2": 1, "3": 1, "4": 1, "5": 1, "6": 1}; !maps.Equal(got, want) || next != nil {
				t.Errorf("requests %v, next %+v; want each of 6 once", got, next)
			}
		})
	}
}

// A search opens at most maxFiles files, then gives a cursor to the next one,
// and the pages together return every request once.
func TestSearchHoldsABoundedNumberOfFiles(t *testing.T) {
	t.Parallel()
	const count = maxFiles + 10
	active := filepath.Join(t.TempDir(), "audit.log")
	paths := []string{active}
	writeAuditFile(t, active, count, count, "")
	want := []string{fmt.Sprintf("%x", count)}
	for n := count - 1; n >= 1; n-- {
		path := fmt.Sprintf("%s.%d", active, n)
		writeAuditFile(t, path, n, n, "")
		paths = append(paths, path)
		want = append(want, fmt.Sprintf("%x", n))
	}
	first, err := searchPaths(t.Context(), paths, nil, Query{}, ExportRows, ExportScan)
	if err != nil || first.Next == nil || len(first.Searched) != maxFiles {
		t.Fatalf("first page: %d files, next %v, error %v; want %d and a cursor", len(first.Searched), first.Next, err, maxFiles)
	}
	rest, err := searchPaths(t.Context(), paths, first.Next, Query{}, ExportRows, ExportScan)
	if err != nil || rest.Next != nil {
		t.Fatalf("second page: next %v, error %v", rest.Next, err)
	}
	if got := append(refsOf(first.Items), refsOf(rest.Items)...); !slices.Equal(got, want) {
		t.Errorf("%d requests, then %d; all in order %t", len(first.Items), len(rest.Items), slices.Equal(got, want))
	}
}

// While the writer rotates and the archiver packs and moves, every search
// returns every request committed before it and names no file missing.
func TestSearchLogBesideTheWriter(t *testing.T) {
	t.Parallel()
	const requests = 1500
	dir := t.TempDir()
	log := audit.OpenAudit(filepath.Join(dir, "audit.log"), audit.Settings{MaxBytes: 4 << 10, MaxFiles: 1024, Append: true,
		Storage: audit.Storage{Archive: filepath.Join(dir, "archive")}})
	committed := make(chan error, 1)
	go func() {
		for n := 1; n <= requests; n++ {
			if err := log.Commit(context.Background(), audit.Event{Kind: audit.RequestRejected, RequestID: fmt.Sprint(n), Decision: "reject"}); err != nil {
				committed <- err
				return
			}
		}
		committed <- nil
	}()
	for running := true; running; {
		select {
		case err := <-committed:
			if err != nil {
				t.Error(err)
			}
			running = false
		case <-time.After(time.Millisecond):
		}
		result, err := SearchLog(t.Context(), log, nil, Query{}, ExportRows, ExportScan)
		if err != nil || len(result.Missing) != 0 || result.Next != nil {
			t.Errorf("missing %v, next %v, error %v", result.Missing, result.Next, err)
			break
		}
		for i, item := range result.Items {
			if want := fmt.Sprint(len(result.Items) - i); item.RequestID != want {
				t.Fatalf("item %d of %d is request %s, want %s", i, len(result.Items), item.RequestID, want)
			}
		}
		if !running && len(result.Items) != requests && !t.Failed() {
			t.Errorf("%d requests after the last commit, want %d", len(result.Items), requests)
		}
	}
	if err := log.Close(context.Background()); err != nil {
		t.Error(err)
	}
}
