// Security log search over written files: paging, cursors and filters.

package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

// writeAuditFile writes request records numbered from..to (oldest first) with
// an administrator record between them, as the writer would.
func writeAuditFile(t *testing.T, path string, from, to int, tail string) {
	t.Helper()
	var text strings.Builder
	base := time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)
	for n := from; n <= to; n++ {
		kind, decision := "request.forwarded", "forwarded"
		if n%2 == 0 {
			kind, decision = "request.rejected", "reject"
		}
		line, err := json.Marshal(audit.Event{
			ID: fmt.Sprintf("e-%d", n), Time: base.Add(time.Duration(n) * time.Second), Kind: kind, RequestID: fmt.Sprintf("%032x", n),
			Stage: "FORWARD", Decision: decision, Status: http.StatusOK, Method: "GET", Path: fmt.Sprintf("/a/%d", n), Operation: "read-a",
			Subject: fmt.Sprintf("user-%d", n%3), Roles: []string{"READER"},
		})
		if err != nil {
			t.Fatal(err)
		}
		text.Write(line)
		text.WriteString("\n" + `{"event_id":"admin-` + fmt.Sprint(n) + `","kind":"admin.read","path":"/admin/status"}` + "\n")
	}
	text.WriteString(tail)
	if err := os.WriteFile(path, []byte(text.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func refsOf(items []RequestView) []string {
	refs := []string{}
	for _, item := range items {
		refs = append(refs, strings.TrimLeft(item.RequestID, "0"))
	}
	return refs
}

func TestSecurityLogSearch(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	writeAuditFile(t, active+".2", 1, 4, "")
	writeAuditFile(t, active+".3", 5, 8, "")
	// The active file ends with a record still being written and the zero
	// tail of a zero-filled file (one 1 MiB fill step).
	writeAuditFile(t, active, 9, 12, `{"event_id":"e-13","kind":"request.forw`+strings.Repeat("\x00", 1<<20))
	// Each file starts with the record naming the file rotated before it.
	// audit.log.4 is gone from the middle: missing; the oldest file's
	// predecessor (.1) is never named missing.
	for name, previous := range map[string]string{"audit.log": "audit.log.4", "audit.log.3": "audit.log.2", "audit.log.2": "audit.log.1"} {
		path := filepath.Join(dir, name)
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		head := `{"event_id":"r-` + name + `","kind":"audit.rotated","file":"` + previous + `"}` + "\n"
		if err := os.WriteFile(path, append([]byte(head), content...), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, missing, err := listLog(active, "")
	if err != nil || !slices.Equal(files, []string{active, active + ".3", active + ".2"}) || !slices.Equal(missing, []string{"audit.log.4"}) {
		t.Fatalf("files %v, missing %v (%v)", files, missing, err)
	}
	// A tombstone says .4 was evicted, not lost.
	if err := os.WriteFile(active+".4.evicted", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, missing, err := listLog(active, ""); err != nil || len(missing) != 0 {
		t.Fatalf("an evicted file listed as missing: %v", missing)
	}

	// Newest first across files; administrator records and the incomplete
	// line are not request results.
	all, err := searchPaths(t.Context(), files, nil, Query{}, 100, PageScan)
	want := []string{"c", "b", "a", "9", "8", "7", "6", "5", "4", "3", "2", "1"}
	if err != nil || !slices.Equal(refsOf(all.Items), want) || all.Next != nil || all.Unreadable != 0 {
		t.Fatalf("all: %v next %v unreadable %d (%v)", refsOf(all.Items), all.Next, all.Unreadable, err)
	}
	if all.Items[0].Decision != "refused" || all.Items[1].Decision != "allowed" || all.Items[1].Stage != "forward" {
		t.Errorf("projection: %+v", all.Items[:2])
	}

	// Pages of three, and a tiny scan budget, both reach every record once. Each
	// page first reads the startup sections of its file and the newer one, here all
	// of their records.
	section, err := os.Stat(active + ".3")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		limit int
		scan  int64
	}{{3, PageScan}, {100, 2*section.Size() + 1400}} {
		got := []string{}
		var cursor *Cursor
		for range 50 {
			result, err := searchPaths(t.Context(), files, cursor, Query{}, tc.limit, tc.scan)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, refsOf(result.Items)...)
			if result.Next == nil {
				break
			}
			cursor = DecodeCursor(EncodeCursor(*result.Next))
		}
		if !slices.Equal(got, want) {
			t.Errorf("limit %d scan %d: %v", tc.limit, tc.scan, got)
		}
	}

	// Filters.
	for _, tc := range []struct {
		query Query
		want  []string
	}{
		{Query{Filter: Filter{ref: fmt.Sprintf("%032x", 7)}}, []string{"7"}},
		{Query{Filter: Filter{subject: "user-1"}}, []string{"a", "7", "4", "1"}},
		{Query{Filter: Filter{decision: "refused"}}, []string{"c", "a", "8", "6", "4", "2"}},
		{Query{from: time.Date(2026, 11, 2, 9, 0, 5, 0, time.UTC), to: time.Date(2026, 11, 2, 9, 0, 8, 0, time.UTC)}, []string{"7", "6", "5"}},
		{Query{Filter: Filter{operation: "other"}}, []string{}},
	} {
		result, err := searchPaths(t.Context(), files, nil, tc.query, 100, PageScan)
		if err != nil || !slices.Equal(refsOf(result.Items), tc.want) {
			t.Errorf("%+v: %v (%v)", tc.query, refsOf(result.Items), err)
		}
	}

	// A page that stopped in the active file resumes after a rotation renamed
	// it: the cursor finds the file by its first record.
	first, err := searchPaths(t.Context(), files, nil, Query{}, 2, PageScan)
	if err != nil || first.Next == nil || first.Next.File != "audit.log" {
		t.Fatalf("first page: %+v (%v)", first.Next, err)
	}
	if err := os.Rename(active, active+".4"); err != nil {
		t.Fatal(err)
	}
	writeAuditFile(t, active, 20, 21, "")
	if files, _, err = listLog(active, ""); err != nil {
		t.Fatal(err)
	}
	rest, err := searchPaths(t.Context(), files, first.Next, Query{}, 100, PageScan)
	if err != nil || !slices.Equal(refsOf(rest.Items), want[2:]) {
		t.Errorf("after rotation: %v (%v)", refsOf(rest.Items), err)
	}
	// A file moved away to archive ends that cursor clearly.
	if err := os.Remove(active + ".4"); err != nil {
		t.Fatal(err)
	}
	if files, _, err = listLog(active, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := searchPaths(t.Context(), files, first.Next, Query{}, 100, PageScan); !errors.Is(err, ErrCursorGone) {
		t.Errorf("archived cursor: %v", err)
	}

	if err := os.WriteFile(active, []byte(`{"event_id":"x","kind":"request.rejected","time":"not a time"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if result, err := searchPaths(t.Context(), []string{filepath.Join(dir, "audit.log")}, nil, Query{}, 100, PageScan); err != nil || result.Unreadable != 1 || len(result.Items) != 0 {
		t.Errorf("damaged record: %+v", result)
	}

	for _, cut := range []bool{true, false} {
		line, err := json.Marshal(audit.Event{ID: "e-cut", Kind: "request.rejected", RequestID: "cut", Stage: "ROUTE", Decision: "reject",
			Status: http.StatusNotFound, Method: "GET", Path: "/" + strings.Repeat("p", audit.MaxLoggedPath-1), Truncated: cut})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(active, append(line, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		result, err := searchPaths(t.Context(), []string{filepath.Join(dir, "audit.log")}, nil, Query{}, 100, PageScan)
		if err != nil || len(result.Items) != 1 || result.Items[0].Truncated != cut {
			t.Errorf("path cut %v read back as %+v (%v)", cut, result.Items, err)
		}
	}

	for _, text := range []string{"", "!!", EncodeCursor(Cursor{File: "../audit.log"}), EncodeCursor(Cursor{File: "audit.log", Offset: -2})} {
		if DecodeCursor(text) != nil {
			t.Errorf("cursor %q accepted", text)
		}
	}
}

func TestSearchReportsVanishedFile(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	writeAuditFile(t, active, 1, 2, "")
	vanished := filepath.Join(dir, "audit.log.1")
	result, err := searchPaths(t.Context(), []string{active, vanished}, nil, Query{}, 100, PageScan)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(vanished)
	if !slices.Contains(result.Missing, name) {
		t.Errorf("vanished file missing from %v", result.Missing)
	}
	if slices.Contains(result.Searched, name) {
		t.Errorf("vanished file searched: %v", result.Searched)
	}
}

// A read of the security log never stops the writer: while a scan holds a
// file open, the writer can still rename the active file at a rotation and
// delete the oldest rotated file at an eviction. Either failing would fail
// the log and stop protected admission.
func TestScanAllowsRotation(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	writeAuditFile(t, active, 1, 4, "")
	during := func(w *walk, act func() error) error {
		t.Helper()
		failed := errors.New("nothing was read")
		used := ledger{act: func() { failed = act() }}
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
		if result, err := w.search(t.Context(), nil, Query{}, 4, PageScan); err != nil || len(result.Items) != 4 {
			t.Fatalf("requests %v (%v), want all four", refsOf(result.Items), err)
		}
		return failed
	}
	if err := during(pathWalk(active), func() error { return os.Rename(active, active+".1") }); err != nil {
		t.Fatalf("rotation rename during a scan: %v", err)
	}
	if err := during(pathWalk(active, active+".1"), func() error { return os.Remove(active + ".1") }); err != nil {
		t.Fatalf("eviction delete during a scan: %v", err)
	}
	if _, err := os.Stat(active + ".1"); !os.IsNotExist(err) {
		t.Fatalf("evicted file still listed: %v", err)
	}
}

func TestSearchStopsWhenCancelled(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, filepath.Join(dir, "audit.log"), 1, 4, "")
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := searchPaths(gone, []string{filepath.Join(dir, "audit.log")}, nil, Query{}, 100, PageScan); !errors.Is(err, context.Canceled) {
		t.Fatalf("search: %v", err)
	}
}

// A record of a newer schema than this gateway reads is counted as
// unreadable, not shown with fields it may have changed.
func TestSecurityLogNewerSchema(t *testing.T) {
	for schema, want := range map[int][]string{audit.EventSchema: {"1"}, audit.ReadSchema: {"1"}, audit.ReadSchema + 1: {}} {
		log := audittest.NewLog(schema)
		log.Batch(audittest.Forwarded("1"))
		result, err := searchPaths(t.Context(), []string{log.Save(t)}, nil, Query{}, 100, PageScan)
		if readable := len(want) > 0; err != nil || !slices.Equal(refsOf(result.Items), want) || (result.Unreadable == 0) != readable || result.Gap == readable {
			t.Errorf("schema %d: requests %v, %d unreadable, gap %t (%v); want %v", schema, refsOf(result.Items), result.Unreadable, result.Gap, err, want)
		}
	}
}
