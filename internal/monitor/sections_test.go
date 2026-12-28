// What a page takes from the files beside the one that it reads: the recoveries of the
// newer ones, and the end of the older one.

package monitor

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

// from is a cursor to the end of the rotated file name beside active.
func from(t *testing.T, active, name string) *Cursor {
	t.Helper()
	head, err := headOf(filepath.Join(filepath.Dir(active), name))
	if err != nil {
		t.Fatal(err)
	}
	return &Cursor{File: name, First: head.ID, Offset: -1}
}

// The file whose recovery took out an outcome was itself replaced as a whole. So that
// recovery does not count, also not for a page that starts in the oldest file.
func TestPageStartsBeforeAReplacedRecovery(t *testing.T) {
	t.Parallel()
	for name, further := range map[string]bool{"last file": false, "file before the last": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := audittest.NewLog(audit.EventSchema)
			admit(l, "ab", "a")
			suspect := l.Batch(outcome("b")...)
			first := l.Rotate()
			l.Run(audit.EventSchema)
			l.Batch(append([]audittest.Event{audittest.Replaced("sync_failed", first.Name, suspect.Start)}, outcome("x")...)...)
			second := l.Rotate()
			l.Run(audit.EventSchema)
			l.Batch(audittest.Replaced("sync_failed", second.Name, 0))
			if further {
				l.Rotate()
			}
			admit(l, "c", "c")
			path := l.Save(t)
			for want, start := range map[string]*Cursor{"cba": nil, "ba": from(t, path, first.Name)} {
				if got, gap, _ := pagesOf(t, path, start, PageScan); !slices.Equal(got, letters(want)) || gap {
					t.Errorf("requests %v, gap %t; want %q and none", got, gap, want)
				}
			}
		})
	}
}

// The run of a file goes on after its last batch was taken out of the log: what comes
// then is shown, and the answer is not complete.
func TestOlderFileLostItsLastBatch(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(audit.EventSchema)
	admit(l, "abc", "a")
	suspect := l.Batch(outcome("b")...)
	old := l.Rotate()
	l.Batch(outcome("c")...)
	l.Rotate()
	l.Run(audit.EventSchema)
	l.Batch(audittest.Replaced("sync_failed", old.Name, suspect.Start))
	admit(l, "d", "d")
	if got, gap, _ := pagesOf(t, l.Save(t), nil, PageScan); !slices.Equal(got, letters("dca")) || !gap {
		t.Errorf("requests %v, gap %t; want d, c and a, and a gap", got, gap)
	}
}

// Each row shows its own record alone, whatever the row before it held.
func TestRowsShareNothing(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(audit.EventSchema)
	l.Batch(audittest.Forwarded("a"))
	l.Batch(audittest.Event{Kind: audit.RequestRejected, Members: `"request_id":"b","subject":"alice","roles":["clerk"],"error":"forbidden","modules":{"m":"x"},"overrides":[7]`})
	result, err := folderWalk(l.Save(t), "").search(t.Context(), nil, Query{}, 100, PageScan)
	if err != nil || len(result.Items) != 2 {
		t.Fatalf("requests %v (%v), want two", refsOf(result.Items), err)
	}
	if b, a := result.Items[0], result.Items[1]; b.Subject == nil || a.Subject != nil || len(a.Roles) != 0 || a.Code != nil || len(a.Modules) != 0 || len(a.TemporaryRules) != 0 {
		t.Errorf("a shows %+v after b %+v", a, b)
	}
}

// Newer files without an event of their own cost a page a bounded number of opens.
func TestPageLooksIntoABoundedNumberOfNewerFiles(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		empty, opens int
		gap          bool
	}{
		"few":  {empty: 20, opens: 2*20 + 2},
		"many": {empty: maxFiles + 44, opens: 2*maxFiles + 2, gap: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "audit.log")
			writeAuditFile(t, path, 2, 2, "")
			for n := range tc.empty {
				if err := os.WriteFile(path+"."+strconv.Itoa(n+2), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			writeAuditFile(t, path+".1", 1, 1, "")
			w := folderWalk(path, "")
			var used ledger
			used.watch(w)
			result, err := w.search(t.Context(), from(t, path, "audit.log.1"), Query{}, 100, PageScan)
			if err != nil || !slices.Equal(refsOf(result.Items), []string{"1"}) || result.Gap != tc.gap || len(used.opened) > tc.opens {
				t.Errorf("requests %v, gap %t after %d opens (%v); want 1, %t and at most %d", refsOf(result.Items), result.Gap, len(used.opened), err, tc.gap, tc.opens)
			}
		})
	}
}

// Two files of one name are two copies of one time: neither goes on from the other.
func TestCopyIsNotTheOlderFile(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(audit.EventSchema)
	l.Batch(outcome("a")...)
	l.Batch(outcome("b")...)
	old := l.Rotate()
	other := audittest.NewLog(audit.EventSchema)
	other.Batch(outcome("c")...)
	path := l.Save(t)
	rotated := filepath.Join(filepath.Dir(path), old.Name)
	for _, content := range [][]byte{other.Content(), old.Content} {
		if err := os.WriteFile(rotated, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(rotated + ".gz"); err != nil {
			replacePacked(t, rotated)
		}
	}
	got, _, _ := pagesOf(t, path, nil, PageScan)
	slices.Sort(got)
	if want := letters("abc"); !slices.Equal(got, want) {
		t.Errorf("requests %v, want %v", got, want)
	}
}

// A file whose first record names the active file goes on from the file before it, not
// from what is in the active one.
func TestRotatedFileNamesTheActiveOne(t *testing.T) {
	t.Parallel()
	old := audittest.NewLog(audit.EventSchema)
	old.Batch(append([]audittest.Event{{Kind: audit.KindRotated, Members: `"file":"` + audittest.Active + `"`}}, outcome("a")...)...)
	older := audittest.NewLog(audit.EventSchema)
	older.Run(audit.EventSchema)
	older.Batch(outcome("z")...)
	l := audittest.NewLog(audit.EventSchema)
	l.Files = []audittest.File{
		{Name: "audit-2026-12-27T00-00-00.000.log", Content: older.Content()},
		{Name: "audit-2026-12-28T00-00-00.000.log", Content: old.Content()},
	}
	admit(l, "c", "c")
	if got, _, _ := pagesOf(t, l.Save(t), nil, PageScan); !slices.Equal(got, letters("caz")) {
		t.Errorf("requests %v, want c, a and z", got)
	}
}
