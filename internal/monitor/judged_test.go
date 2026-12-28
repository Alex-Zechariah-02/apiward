// What a page may show of a part of the log that it cannot judge from the file that
// it reads alone, or not within its budget.

package monitor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

// pagesOf reads a log from start on in pages of budget bytes, and fails when a page
// does not get on.
func pagesOf(t *testing.T, path string, start *Cursor, budget int64) (requests []string, gap bool, pages int) {
	t.Helper()
	requests = []string{}
	for more := true; more; more = start != nil {
		result, err := folderWalk(path, "").search(t.Context(), start, Query{}, 100, budget)
		if err != nil {
			t.Fatal(err)
		}
		if next := result.Next; next != nil && start != nil && next.File == start.File && start.Offset >= 0 && next.Offset >= start.Offset {
			t.Fatalf("the page from %+v goes on at %+v", start, next)
		}
		requests = append(requests, lettersOf(result)...)
		gap, start = !complete(result) && result.Next == nil, result.Next
		pages++
	}
	return requests, gap, pages
}

// A page that starts in the file of a failed sync leaves out what the newer files say
// did not count, also when the writer rotated again before it said so.
func TestPageStartsInASuspectFile(t *testing.T) {
	t.Parallel()
	for name, rotated := range map[string]bool{"next file": false, "file after the next": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := audittest.NewLog(audit.EventSchema)
			admit(l, "ab", "a")
			suspect := l.Batch(outcome("b")...)
			old := l.Rotate()
			l.Run(audit.EventSchema)
			if rotated {
				l.Batch(audittest.Unknown("x"))
				l.Rotate()
			}
			l.Batch(audittest.Replaced("sync_failed", old.Name, suspect.Start))
			admit(l, "c", "c")
			path := l.Save(t)
			head, err := headOf(filepath.Join(filepath.Dir(path), old.Name))
			if err != nil {
				t.Fatal(err)
			}
			got, gap, _ := pagesOf(t, path, &Cursor{File: old.Name, First: head.ID, Offset: -1}, PageScan)
			if want := []string{"a"}; !slices.Equal(got, want) || gap {
				t.Errorf("requests %v, gap %t; want %v and none", got, gap, want)
			}
		})
	}
}

// padded is a record of about 60 KiB.
func padded(kind, id string) audittest.Event {
	return audittest.Event{Kind: kind, Members: fmt.Sprintf(`"request_id":"%s","decision":"forwarded","pad":"%s"`, id, strings.Repeat("x", 60<<10))}
}

// A batch that a whole page cannot hold is left out and marked, and the pages reach
// what is older. A page that can hold it shows it.
func TestPageLeavesOutWhatItCannotJudge(t *testing.T) {
	t.Parallel()
	const records = 40 // 2.4 MiB
	l := audittest.NewLog(audit.EventSchema)
	admit(l, "ab", "a")
	var large []audittest.Event
	for range records {
		large = append(large, padded(audit.RequestForwarded, "e"))
	}
	l.Batch(large...)
	l.Batch(outcome("b")...)
	path := l.Save(t)
	all := append(append([]string{"b"}, slices.Repeat([]string{"e"}, records)...), "a")
	for budget, want := range map[int64][]string{1 << 20: {"b", "a"}, PageScan: all} {
		got, gap, pages := pagesOf(t, path, nil, budget)
		if lost := len(want) < len(all); !slices.Equal(got, want) || gap != lost || lost && pages < 3 {
			t.Errorf("pages of %d bytes: %d requests %.40v, gap %t after %d pages; want %d and %t", budget, len(got), got, gap, pages, len(want), lost)
		}
	}
}

// What a start says can fill more than a page. No page then shows a request of the
// file before it, as the rest can take it out of the log.
func TestPageNeedsTheWholeStartupSection(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(audit.EventSchema)
	admit(l, "z", "z")
	l.Rotate()
	admit(l, "ab", "a")
	suspect := l.Batch(outcome("b")...)
	old := l.Rotate()
	l.Run(audit.EventSchema)
	for range 20 { // 1.2 MiB
		l.Batch(padded(audit.RequestUnknown, "u"))
	}
	l.Batch(audittest.Replaced("sync_failed", old.Name, suspect.Start))
	admit(l, "c", "c")
	path := l.Save(t)
	unknown := slices.Repeat([]string{"u"}, 20)
	for budget, want := range map[int64][]string{1 << 20: {"z"}, PageScan: append(append([]string{"c"}, unknown...), "a", "z")} {
		if got, gap, _ := pagesOf(t, path, nil, budget); !slices.Equal(got, want) || gap != (len(want) == 1) {
			t.Errorf("pages of %d bytes: requests %v, gap %t; want %v", budget, got, gap, want)
		}
	}
}

// Whatever a page may read, the pages reach the start of the log, show no request
// that does not count, and tell when they left one out.
func TestPagesOfAnyBudgetGetOn(t *testing.T) {
	t.Parallel()
	for name, tc := range evidences() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := tc.log(t)
			for budget := int64(1); budget < 8<<10; budget += 211 {
				got, gap, _ := pagesOf(t, path, nil, budget)
				left := letters(tc.shown)
				for _, request := range got {
					at := slices.Index(left, request)
					if at < 0 {
						t.Fatalf("pages of %d bytes: requests %v, want no more than those of %q", budget, got, tc.shown)
					}
					left = left[at+1:]
				}
				if !gap && (tc.partial || len(got) < len(tc.shown)) {
					t.Errorf("pages of %d bytes: requests %v of %q, and no gap", budget, got, tc.shown)
				}
			}
		})
	}
}

// What is in the active file but was not synced is not shown.
func TestSearchEndsAtTheSyncedEnd(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(audit.EventSchema)
	admit(l, "ab", "a")
	synced := l.Size()
	l.Batch(outcome("b")...)
	w := folderWalk(l.Save(t), "")
	list := w.snapshot
	w.snapshot = func(read func(audit.Snapshot) error) error {
		return list(func(s audit.Snapshot) error {
			s.Synced = synced
			return read(s)
		})
	}
	result, err := w.search(t.Context(), nil, Query{}, 100, PageScan)
	if err != nil || !slices.Equal(refsOf(result.Items), []string{"a"}) || !complete(result) {
		t.Errorf("requests %v, gap %t (%v); want a alone", refsOf(result.Items), result.Gap, err)
	}
}

// Another program cut the active file below what was synced: the rest is shown, and
// the answer is not complete.
func TestSearchMarksAShortenedActiveFile(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(audit.EventSchema)
	admit(l, "ab", "a")
	kept := l.Size()
	l.Batch(outcome("b")...)
	path := l.Save(t)
	w := folderWalk(path, "")
	list := w.snapshot
	w.snapshot = func(read func(audit.Snapshot) error) error {
		return list(func(s audit.Snapshot) error { return errors.Join(os.Truncate(path, kept), read(s)) })
	}
	result, err := w.search(t.Context(), nil, Query{}, 100, PageScan)
	if err != nil || !slices.Equal(refsOf(result.Items), []string{"a"}) || complete(result) {
		t.Errorf("requests %v, complete %t (%v); want a alone and a gap", refsOf(result.Items), complete(result), err)
	}
}

// written is a log that the gateway wrote and closed: two requests, and one without
// an outcome between them.
func written(t *testing.T) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	log := audit.OpenAudit(path, audit.Settings{MaxBytes: audit.DefaultAuditBytes, MaxFiles: 64, Append: true})
	for _, e := range []audit.Event{
		{Kind: audit.RequestAdmitted, RequestID: "a"}, {Kind: audit.RequestAdmitted, RequestID: "c"},
		{Kind: audit.RequestForwarded, RequestID: "a"}, {Kind: audit.RequestAdmitted, RequestID: "b"},
		{Kind: audit.RequestForwarded, RequestID: "b"},
	} {
		if err := log.Commit(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	content, err := audit.ReadContent(path)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// accepted reads the rule of the format from content: a record counts once the trailer
// of its batch is whole. It returns the requests with an outcome, newest first, and
// those with an admission alone.
func accepted(content []byte) (settled, open []string) {
	settled = []string{}
	var batch string
	for line := range strings.Lines(string(content)) {
		batch += line
		if !strings.HasSuffix(line, "\n") || !strings.Contains(line, `"kind":"audit.chain"`) {
			continue
		}
		for _, id := range []string{"a", "b", "c"} {
			switch {
			case !strings.Contains(batch, `"request_id":"`+id+`"`):
			case strings.Contains(batch, audit.RequestAdmitted):
				open = append(open, id)
			default:
				settled = append([]string{id}, settled...)
				open = slices.DeleteFunc(open, func(other string) bool { return other == id })
			}
		}
		batch = ""
	}
	return settled, open
}

// A log cut at any byte shows no outcome that the start then rejects, and every one
// that it accepts. Each start syncs files, so it reads the cuts in the last outcome.
func TestSearchOfACutLogFollowsTheStart(t *testing.T) {
	t.Parallel()
	content := written(t)
	outcome := bytes.LastIndex(content, []byte(audit.RequestForwarded))
	trailer := outcome + bytes.Index(content[outcome:], []byte(audit.KindChain))
	end := trailer + bytes.IndexByte(content[trailer:], '\n') + 1
	if settled, open := accepted(content); !slices.Equal(settled, []string{"b", "a"}) || !slices.Equal(open, []string{"c"}) {
		t.Fatalf("the log holds the outcomes %v and the admissions %v", settled, open)
	}
	const parts = 8 // most of the time is that of the disk
	for part := range parts {
		t.Run(strconv.Itoa(part), func(t *testing.T) {
			t.Parallel()
			for size := part; size <= len(content); size += parts {
				path := filepath.Join(t.TempDir(), "audit.log")
				if err := os.WriteFile(path, content[:size], 0o600); err != nil {
					t.Fatal(err)
				}
				settled, open := accepted(content[:size])
				for limit, budget := range map[int]int64{100: PageScan, ExportRows: ExportScan} {
					result, err := searchPaths(t.Context(), []string{path}, nil, Query{}, limit, budget)
					if err != nil || !slices.Equal(refsOf(result.Items), settled) || !complete(result) {
						t.Fatalf("cut at %d: requests %v, complete %t (%v); want %v", size, refsOf(result.Items), complete(result), err, settled)
					}
				}
				if size < outcome || size > end {
					continue
				}
				if _, unknown, whole := startOn(t, path, time.Hour); !slices.Equal(unknown, open) || !whole {
					t.Fatalf("cut at %d: the start gives %v an unknown outcome, all read %t; want %v", size, unknown, whole, open)
				}
			}
		})
	}
}
