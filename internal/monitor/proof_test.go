// A cursor to a file that no page has read yet proves that file as one inside a
// file does.

package monitor

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// unreadPage writes a log whose archive holds audit.log.1 as write leaves it, and
// returns the cursor of a page that ends before that file.
func unreadPage(t *testing.T, write func(file string)) (active, archive string, next *Cursor) {
	t.Helper()
	dir := t.TempDir()
	active, archive = filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
	if err := os.Mkdir(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(archive, "audit.log.1"))
	writeAuditFile(t, active, 5, 6, "")
	info, err := os.Stat(active)
	if err != nil {
		t.Fatal(err)
	}
	first, err := folderWalk(active, archive).search(t.Context(), nil, Query{}, 100, smallReads*info.Size())
	if err != nil || first.Next == nil || first.Next.Offset != -1 || !slices.Equal(refsOf(first.Items), []string{"6", "5"}) {
		t.Fatalf("requests %v, next %+v (%v); want 6 and 5 and a cursor to an unread file", refsOf(first.Items), first.Next, err)
	}
	return active, archive, DecodeCursor(EncodeCursor(*first.Next))
}

func TestUnreadCursorProvesItsFile(t *testing.T) {
	t.Parallel()
	const torn = `{"event_id":"`
	for name, tc := range map[string]struct {
		torn   bool // the file holds no whole record, and ends in zero bytes
		change func(t *testing.T, active, file string)
		gone   bool
	}{
		"unchanged": {change: func(*testing.T, string, string) {}},
		"packed":    {change: func(t *testing.T, _, file string) { replacePacked(t, file) }},
		"moved": {change: func(t *testing.T, active, file string) {
			if err := os.Rename(file, active+".1"); err != nil {
				t.Fatal(err)
			}
		}},
		"another file in its place": {gone: true, change: func(t *testing.T, _, file string) { writeAuditFile(t, file, 3, 4, "") }},
		"another file elsewhere": {gone: true, change: func(t *testing.T, active, file string) {
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
			writeAuditFile(t, active+".1", 3, 4, "")
		}},
		"without a record, packed": {torn: true, change: func(t *testing.T, _, file string) {
			writeAuditFile(t, file, 1, 0, torn)
			replacePacked(t, file)
		}},
		"without a record, another file": {torn: true, gone: true, change: func(t *testing.T, _, file string) { writeAuditFile(t, file, 1, 0, torn+"3") }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			want := []string{"2", "1"}
			active, archive, next := unreadPage(t, func(file string) {
				if tc.torn {
					want = []string{}
					writeAuditFile(t, file, 1, 0, torn+strings.Repeat("\x00", 16))
					return
				}
				writeAuditFile(t, file, 1, 2, "")
			})
			tc.change(t, active, filepath.Join(archive, "audit.log.1"))
			rest, err := folderWalk(active, archive).search(t.Context(), next, Query{}, 100, PageScan)
			if tc.gone {
				if !errors.Is(err, ErrCursorGone) {
					t.Errorf("after %+v: requests %v (%v), want %v", next, refsOf(rest.Items), err, ErrCursorGone)
				}
				return
			}
			if err != nil || !slices.Equal(refsOf(rest.Items), want) {
				t.Errorf("after %+v: requests %v (%v), want %v", next, refsOf(rest.Items), err, want)
			}
		})
	}
}

// The file after a page cannot be read when the page ends: the requests found stay,
// the fault is told, and the next page goes on when the fault was short.
func TestPageEndsBeforeAnUnreadableFile(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		fault error
		away  bool
	}{
		"read error":   {fault: errors.New("too many open files")},
		"archive away": {fault: securitylog.ErrAway, away: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			active, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
			if err := os.Mkdir(archive, 0o700); err != nil {
				t.Fatal(err)
			}
			writeAuditFile(t, filepath.Join(archive, "audit.log.1"), 1, 2, "")
			writeAuditFile(t, active, 5, 6, "")
			info, err := os.Stat(active)
			if err != nil {
				t.Fatal(err)
			}
			w := folderWalk(active, archive)
			w.open = func(securitylog.File) (audit.LogReader, error) { return nil, tc.fault }
			first, err := w.search(t.Context(), nil, Query{}, 100, smallReads*info.Size())
			if err != nil || first.Next == nil || first.Unlisted != tc.away || errors.Is(first.Stale, tc.fault) == tc.away {
				t.Fatalf("next %+v, unlisted %t, stale %v (%v); want a cursor and the fault", first.Next, first.Unlisted, first.Stale, err)
			}
			for name, open := range map[string]opener{"the next page": byPath, "the next page with the fault": w.open} {
				w := folderWalk(active, archive)
				w.open = open
				rest, err := w.search(t.Context(), DecodeCursor(EncodeCursor(*first.Next)), Query{}, 100, PageScan)
				if name == "the next page" && (err != nil || !slices.Equal(append(refsOf(first.Items), refsOf(rest.Items)...), []string{"6", "5", "2", "1"})) {
					t.Errorf("%s: requests %v after %v (%v), want each of 6, 5, 2 and 1 once", name, refsOf(rest.Items), refsOf(first.Items), err)
				}
				if name != "the next page" && !tc.away && !errors.Is(err, tc.fault) {
					t.Errorf("%s: %v, want %v", name, err, tc.fault)
				}
			}
		})
	}
}

// The check of the files after a scan does not hide that the next one was not read.
func TestSearchReportsTheUnreadNextFile(t *testing.T) {
	t.Parallel()
	open, archive := awayLog(t)
	next := filepath.Join(archive, "audit.log.2")
	if err := errors.Join(os.Remove(next), os.WriteFile(next+".gz", []byte("not gzip"), 0o600)); err != nil {
		t.Fatal(err)
	}
	log := open()
	settle(t, log)
	info, err := os.Stat(log.Path())
	if err != nil {
		t.Fatal(err)
	}
	result, err := SearchLog(t.Context(), log, nil, Query{}, 100, smallReads*info.Size())
	if err != nil || result.Next == nil || !slices.Equal(refsOf(result.Items), []string{"6", "5"}) {
		t.Fatalf("requests %v, next %+v (%v); want 6 and 5 and a cursor", refsOf(result.Items), result.Next, err)
	}
	if result.Stale == nil {
		t.Error("the damaged next file is not reported")
	}
}

// A page that ends at a file's first line leaves the check for a missing file
// before it to the next page.
func TestGapBeforeAReadFileIsNamed(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active+".1", 1, 2, "")
	writeAuditFile(t, active, 5, 6, "")
	prependMarker(t, active, "audit.log.2")
	w := folderWalk(active, "")
	head, err := headOf(active)
	if err != nil {
		t.Fatal(err)
	}
	result, err := w.search(t.Context(), &Cursor{File: "audit.log", First: head.ID}, Query{}, 100, PageScan)
	if err != nil || !slices.Equal(result.Missing, []string{"audit.log.2"}) || !slices.Equal(refsOf(result.Items), []string{"2", "1"}) {
		t.Errorf("requests %v, missing %v (%v); want 2 and 1, and audit.log.2 missing", refsOf(result.Items), result.Missing, err)
	}
}

// The first record that a stopped page reads for its cursor is within its budget.
func TestCursorCountsAgainstTheBudget(t *testing.T) {
	t.Parallel()
	const scan = securityLogWindow + headBytes
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active+".1", 1, 20000, "") // more than scan
	writeAuditFile(t, active, 20001, 20001, "")
	w := folderWalk(active, "")
	var used ledger
	used.watch(w)
	result, err := w.search(t.Context(), nil, Query{}, 1<<20, scan)
	if err != nil || result.Next == nil {
		t.Fatalf("next %v (%v), want a stopped search", result.Next, err)
	}
	if used.bytes > scan {
		t.Errorf("read %d bytes, want at most %d", used.bytes, scan)
	}
}
