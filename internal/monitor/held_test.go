// Searches over the files a snapshot held: files that rotate, move or go after
// it are still read, and one that went before is named missing.

package monitor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// snapshotOf is the snapshot of a log whose files are paths, newest first.
func snapshotOf(paths ...string) (audit.Snapshot, error) {
	s := audit.Snapshot{Path: paths[0]}
	for _, path := range slices.Backward(paths[1:]) {
		file, ok := securitylog.Parse(filepath.Base(path), paths[0])
		if !ok {
			return s, fmt.Errorf("%s is not a rotated name", path)
		}
		file.Dir = filepath.Dir(path)
		s.Files = append(s.Files, file)
	}
	active, err := audit.OpenLog(paths[0])
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	s.Active = active
	return s, err
}

func searchPaths(ctx context.Context, paths []string, start *Cursor, query Query, limit int, scan int64) (Result, error) {
	s, err := snapshotOf(paths...)
	if err != nil {
		return Result{}, err
	}
	files, missing, err := hold(s, start, scan)
	if err != nil {
		return Result{}, err
	}
	result, err := search(ctx, &held{files: files}, start, query, limit, scan)
	result.Missing = missing
	return result, errors.Join(err, closeFiles(files))
}

// listLog names the files and the missing files of a log at rest.
func listLog(active, archive string) (paths, missing []string, err error) {
	found, err := audit.ListFiles(active, archive)
	if err != nil {
		return nil, nil, err
	}
	paths = []string{active}
	for _, f := range slices.Backward(found.Files) {
		paths = append(paths, f.Path())
	}
	s, err := snapshotOf(paths...)
	if err != nil {
		return nil, nil, err
	}
	s.Listing = found
	if s.Evicted, err = audit.Tombstones(active); err != nil {
		return nil, nil, err
	}
	files, missing, err := identify(s)
	if s.Active != nil {
		err = errors.Join(err, s.Active.Close())
	}
	paths = nil
	for _, f := range files {
		paths = append(paths, f.path)
	}
	return paths, missing, err
}

func TestHeldFilesOutliveTheirMoves(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		start *Cursor
		move  func(t *testing.T, active string) error
		want  []string
	}{
		{name: "rotated", want: []string{"4", "3", "2", "1"}, move: func(_ *testing.T, active string) error { return rotate(active, 2) }},
		{name: "packed", want: []string{"4", "3", "2", "1"}, move: func(t *testing.T, active string) error {
			pack(t, active+".1")
			return os.Remove(active + ".1")
		}},
		{name: "evicted", want: []string{"4", "3", "2", "1"}, move: func(_ *testing.T, active string) error { return os.Remove(active + ".1") }},
		{name: "evicted under a cursor", start: &Cursor{File: "audit.log.1", First: "e-1", Offset: -1}, want: []string{"2", "1"},
			move: func(_ *testing.T, active string) error { return os.Remove(active + ".1") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			active := filepath.Join(t.TempDir(), "audit.log")
			writeAuditFile(t, active+".1", 1, 2, "")
			writeAuditFile(t, active, 3, 4, "")
			s, err := snapshotOf(active, active+".1")
			if err != nil {
				t.Fatal(err)
			}
			files, missing, err := hold(s, tc.start, PageScan)
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.move(t, active); err != nil {
				t.Fatal(err)
			}
			result, err := search(t.Context(), &held{files: files}, tc.start, Query{}, 100, PageScan)
			if err := errors.Join(err, closeFiles(files)); err != nil {
				t.Fatal(err)
			}
			if refs := refsOf(result.Items); !slices.Equal(refs, tc.want) || len(missing) != 0 || result.Next != nil {
				t.Fatalf("requests %v, missing %v, next %v; want %v", refs, missing, result.Next, tc.want)
			}
		})
	}
}

// The active file can be held between its creation and its first record; the
// next page still finds it.
func TestCursorNamesAFileHeldEmpty(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(active, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := snapshotOf(active)
	if err != nil {
		t.Fatal(err)
	}
	files, _, err := hold(s, nil, PageScan)
	if err != nil {
		t.Fatal(err)
	}
	writeAuditFile(t, active, 1, 2, "")
	first, err := search(t.Context(), &held{files: files}, nil, Query{}, 1, PageScan)
	if err := errors.Join(err, closeFiles(files)); err != nil {
		t.Fatal(err)
	}
	rest, err := searchPaths(t.Context(), []string{active}, first.Next, Query{}, 1, PageScan)
	if err != nil || !slices.Equal(refsOf(rest.Items), []string{"1"}) {
		t.Fatalf("after %+v: %v, error %v", first.Next, refsOf(rest.Items), err)
	}
}

// A page opens the files its byte budget reaches and the one its next cursor
// names, however many the log keeps.
func TestHoldOpensOnlyWhatTheScanReaches(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	paths := []string{active}
	writeAuditFile(t, active, 9, 10, "")
	for n := 4; n >= 1; n-- {
		path := fmt.Sprintf("%s.%d", active, n)
		writeAuditFile(t, path, 2*n-1, 2*n, "")
		paths = append(paths, path)
	}
	size, err := os.Stat(active)
	if err != nil {
		t.Fatal(err)
	}
	s, err := snapshotOf(paths...)
	if err != nil {
		t.Fatal(err)
	}
	files, _, err := hold(s, nil, size.Size())
	if err != nil {
		t.Fatal(err)
	}
	result, err := search(t.Context(), &held{files: files}, nil, Query{}, 100, size.Size())
	if err := errors.Join(err, closeFiles(files)); err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || result.Next == nil || result.Next.File != "audit.log.4" {
		t.Fatalf("%d files open, next %+v; want 2 and audit.log.4", len(files), result.Next)
	}
}

// A search over more files than it may hold open gives a cursor at the last one
// it holds, and the pages together return every request once.
func TestSearchHoldsABoundedNumberOfFiles(t *testing.T) {
	t.Parallel()
	const count = maxHeld + 10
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
	s, err := snapshotOf(paths...)
	if err != nil {
		t.Fatal(err)
	}
	files, _, err := hold(s, nil, ExportScan)
	if err != nil {
		t.Fatal(err)
	}
	if err := closeFiles(files); err != nil || len(files) != maxHeld {
		t.Fatalf("%d files open (%v), want %d", len(files), err, maxHeld)
	}
	first, err := searchPaths(t.Context(), paths, nil, Query{}, ExportRows, ExportScan)
	if err != nil || first.Next == nil {
		t.Fatalf("first page: next %v, error %v", first.Next, err)
	}
	rest, err := searchPaths(t.Context(), paths, first.Next, Query{}, ExportRows, ExportScan)
	if err != nil || rest.Next != nil {
		t.Fatalf("second page: next %v, error %v", rest.Next, err)
	}
	if got := append(refsOf(first.Items), refsOf(rest.Items)...); len(first.Items) != maxHeld-1 || !slices.Equal(got, want) {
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
