// Searches over two different files of one plain name while one of them moves or
// goes, and the budget that telling such files apart takes.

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

// The packed file holds requests 1 and 2 and is read before the plain one,
// which holds 3 and 4.
func TestCursorProvesItsFile(t *testing.T) {
	t.Parallel()
	remove := func(name string) func(string) error {
		return func(archive string) error { return os.Remove(filepath.Join(archive, name)) }
	}
	for name, tc := range map[string]struct {
		limit  int
		read   int // files that the first page may read, beyond the active one; -1 for no bound
		change func(archive string) error
		want   []string // nil for ErrCursorGone
	}{
		"both there": {limit: 3, read: -1, want: []string{"1", "4", "3"}, change: func(string) error { return nil }},
		"moved": {limit: 3, read: -1, want: []string{"1", "4", "3"}, change: func(archive string) error {
			return os.Rename(filepath.Join(archive, "audit.log.1.gz"), filepath.Join(archive, "..", "audit.log.1.gz"))
		}},
		"gone, read in part":               {limit: 3, read: -1, change: remove("audit.log.1.gz")},
		"gone, still unread":               {limit: 100, read: 0, change: remove("audit.log.1.gz")},
		"gone, unread after the other one": {limit: 100, read: 1, change: remove("audit.log.1")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			active, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
			if err := os.Mkdir(archive, 0o700); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(archive, "audit.log.1")
			writeAuditFile(t, file, 1, 2, "")
			replacePacked(t, file)
			writeAuditFile(t, file, 3, 4, "")
			writeAuditFile(t, active, 5, 6, "")
			scan := int64(PageScan)
			if tc.read >= 0 {
				// The files are of one size: request numbers of one digit.
				info, err := os.Stat(active)
				if err != nil {
					t.Fatal(err)
				}
				scan = int64(1+tc.read) * smallReads * info.Size()
			}
			first, err := folderWalk(active, archive).search(t.Context(), nil, Query{}, tc.limit, scan)
			if err != nil || first.Next == nil {
				t.Fatalf("first page: next %v (%v), want a stopped search", first.Next, err)
			}
			if err := tc.change(archive); err != nil {
				t.Fatal(err)
			}
			rest, err := folderWalk(active, archive).search(t.Context(), DecodeCursor(EncodeCursor(*first.Next)), Query{}, 100, PageScan)
			if tc.want == nil {
				if !errors.Is(err, ErrCursorGone) {
					t.Errorf("after %+v: requests %v (%v), want %v", first.Next, refsOf(rest.Items), err, ErrCursorGone)
				}
				return
			}
			if err != nil || !slices.Equal(refsOf(rest.Items), tc.want) {
				t.Errorf("after %+v: requests %v (%v), want %v", first.Next, refsOf(rest.Items), err, tc.want)
			}
		})
	}
}

// What the listing read to tell copies counts against the page, which still
// reads one window.
func TestListingCountsAgainstTheBudget(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active+".1", 1, 20000, "") // more than one window
	writeAuditFile(t, active, 20001, 20001, "")
	w := folderWalk(active, "")
	list := w.snapshot
	w.snapshot = func(read func(audit.Snapshot) error) error {
		return list(func(s audit.Snapshot) error {
			s.Compared = PageScan
			return read(s)
		})
	}
	var used ledger
	used.watch(w)
	result, err := w.search(t.Context(), nil, Query{}, 1<<20, PageScan)
	if err != nil || result.Next == nil {
		t.Fatalf("next %v (%v), want a stopped search", result.Next, err)
	}
	if used.bytes == 0 || used.bytes > securityLogWindow+headBytes {
		t.Errorf("read %d bytes, want at most a window and a first record", used.bytes)
	}
}

// siblings writes a log whose active file holds requests 5 and 6 after two files
// of one name, of requests 1 and 2 in the archive and 3 and 4 in the log folder.
func siblings(t *testing.T) (active, archive, old, live string) {
	t.Helper()
	dir := t.TempDir()
	active, archive = filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
	if err := os.Mkdir(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	old, live = filepath.Join(archive, "audit.log.1"), active+".1"
	writeAuditFile(t, old, 1, 2, "")
	writeAuditFile(t, live, 3, 4, "")
	writeAuditFile(t, active, 5, 6, "")
	return active, archive, old, live
}

// Packing the file that is still unread between two pages does not move it
// before the one that the search stopped in.
func TestPagesKeepTheOrderOfSiblings(t *testing.T) {
	t.Parallel()
	active, archive, _, live := siblings(t)
	first, err := folderWalk(active, archive).search(t.Context(), nil, Query{}, 3, PageScan)
	if err != nil || first.Next == nil {
		t.Fatalf("first page: next %v (%v), want a stopped search", first.Next, err)
	}
	replacePacked(t, live)
	rest, err := folderWalk(active, archive).search(t.Context(), DecodeCursor(EncodeCursor(*first.Next)), Query{}, 100, PageScan)
	got := append(refsOf(first.Items), refsOf(rest.Items)...)
	if want := []string{"6", "5", "2", "1", "4", "3"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("requests %v (%v), want %v", got, err, want)
	}
}

// One of two siblings is evicted during a page and the other takes its path: a
// page reads what is left once.
func TestSiblingInAnotherPlaceIsReadOnce(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		opened int // the change comes before this file is opened
		want   []string
	}{
		"evicted after its scan":  {opened: 4, want: []string{"6", "5", "2", "1", "4", "3"}},
		"evicted before its scan": {opened: 3, want: []string{"6", "5", "4", "3"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			active, archive, old, live := siblings(t)
			replacePacked(t, old)
			replacePacked(t, live)
			w := folderWalk(active, archive)
			w.evicted("audit.log.1")
			change := func() {
				if err := errors.Join(os.Remove(old+".gz"), os.Rename(live+".gz", old+".gz")); err != nil {
					t.Error(err)
				}
			}
			open, opened := w.open, 0
			w.open = func(f securitylog.File) (audit.LogReader, error) {
				// The first two reads tell the siblings apart; the third is the scan of the first.
				if opened++; opened == tc.opened {
					change()
				}
				return open(f)
			}
			result, err := w.search(t.Context(), nil, Query{}, 100, PageScan)
			if err != nil || !slices.Equal(refsOf(result.Items), tc.want) || len(result.Missing) != 0 || result.Next != nil {
				t.Errorf("requests %v, missing %v, next %v (%v), want %v", refsOf(result.Items), result.Missing, result.Next, err, tc.want)
			}
		})
	}
}
