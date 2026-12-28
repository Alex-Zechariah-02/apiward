// Backward log scanning stops at a budget cut and rejects short reads.

package monitor

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// A page whose bytes run out inside a record stops before it, and the next page
// shows it. The same few bytes on a page that has read nothing else would never
// do: that page leaves the record out and says so.
func TestScanLinesBackwardStopsOnBudgetCut(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active+".1", 1, 1, "")
	writeAuditFile(t, active, 2, 2, "")
	info, err := os.Stat(active)
	if err != nil {
		t.Fatal(err)
	}
	size := info.Size()
	old, err := os.Stat(active + ".1")
	if err != nil {
		t.Fatal(err)
	}
	page, err := searchPaths(t.Context(), []string{active, active + ".1"}, nil, Query{}, 100, smallReads*size+old.Size()+10)
	if err != nil || page.Next == nil || page.Next.File != "audit.log.1" || page.Next.Offset != old.Size() || page.Gap || !slices.Equal(refsOf(page.Items), []string{"2"}) {
		t.Fatalf("requests %v, next %+v, gap %t (%v); want 2 and a cursor to the end of audit.log.1", refsOf(page.Items), page.Next, page.Gap, err)
	}
	rest, err := searchPaths(t.Context(), []string{active, active + ".1"}, page.Next, Query{}, 100, PageScan)
	if err != nil || rest.Next != nil || rest.Gap || !slices.Equal(refsOf(rest.Items), []string{"1"}) {
		t.Errorf("requests %v, next %+v, gap %t (%v); want 1 and no gap", refsOf(rest.Items), rest.Next, rest.Gap, err)
	}
	next, pages := (*Cursor)(nil), 0
	for ; pages == 0 || next != nil; pages++ {
		result, err := searchPaths(t.Context(), []string{active}, next, Query{}, 100, size+10) // after its startup section
		if err != nil || len(result.Items) != 0 || !result.Gap || result.Next != nil && next != nil && result.Next.Offset >= next.Offset {
			t.Fatalf("page %d after %+v: requests %v, next %+v, gap %t (%v); want none, a gap and an earlier place", pages, next, refsOf(result.Items), result.Next, result.Gap, err)
		}
		next = result.Next
	}
}

// cutting calls cut after the first read past the start of a file.
type cutting struct {
	audit.LogReader
	cut func()
}

func (c *cutting) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.LogReader.ReadAt(p, off)
	if off > 0 && c.cut != nil {
		c.cut()
		c.cut = nil
	}
	return n, err
}

func TestScanLinesBackwardRejectsShortRead(t *testing.T) {
	t.Parallel()
	const count = 20000 // more than one window
	t.Run("complete multi-window file", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "audit.log")
		writeAuditFile(t, path, 1, count, "")
		result, err := searchPaths(t.Context(), []string{path}, nil, Query{}, 1<<20, PageScan)
		refs := refsOf(result.Items)
		if err != nil || result.Next != nil || len(refs) != count || refs[0] != fmt.Sprintf("%x", count) || refs[count-1] != "1" {
			t.Fatalf("%d requests, next %+v (%v); want all %d", len(refs), result.Next, err, count)
		}
	})

	for _, tc := range []struct {
		name  string
		ratio int64
	}{
		{name: "truncated to empty", ratio: 0},
		{name: "truncated mid-prefix", ratio: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			active := filepath.Join(t.TempDir(), "audit.log")
			path := active + ".1"
			writeAuditFile(t, path, 1, count, "")
			writeAuditFile(t, active, count+1, count+1, "")
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			prefix := info.Size() - securityLogWindow
			if prefix <= 0 {
				t.Fatalf("the file has %d bytes, want more than one window", info.Size())
			}
			var target int64
			if tc.ratio > 0 {
				target = prefix / tc.ratio
			}
			w := pathWalk(active, path)
			w.open = func(f securitylog.File) (audit.LogReader, error) {
				file, err := byPath(f)
				return &cutting{LogReader: file, cut: func() {
					if err := os.Truncate(path, target); err != nil {
						t.Errorf("truncate: %v", err)
					}
				}}, err
			}
			result, err := w.search(t.Context(), nil, Query{}, 1<<20, PageScan)
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("short read error = %v, want %v", err, io.ErrUnexpectedEOF)
			}
			// The requests are of like size, so those of the prefix have low numbers.
			for _, item := range result.Items {
				var number int64
				if _, err := fmt.Sscanf(item.RequestID, "%x", &number); err != nil || number*info.Size() < (prefix/2)*count {
					t.Fatalf("request %s of the short prefix is shown (%v)", item.RequestID, err)
				}
			}
		})
	}
}

func headOf(path string) (headRecord, error) {
	file, err := audit.OpenLog(path)
	if err != nil {
		return headRecord{}, err
	}
	head, err := readHead(file)
	return head, errors.Join(err, file.Close())
}

// A file's identity is its first record: a damaged first line is named by
// its bytes, never the empty identity an empty file has.
func TestFirstRecordRefusesADamagedFirstLine(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for name, content := range map[string]string{"empty.log": "", "writing.log": "{\"event_id\":\"a"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if head, err := headOf(path); err != nil || head.ID != "" {
			t.Fatalf("%s: %+v, %v; want no identity and no error", name, head, err)
		}
	}
	path := filepath.Join(dir, "damaged.log")
	if err := os.WriteFile(path, []byte("not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	head, err := headOf(path)
	if err != nil || head.ID == "" {
		t.Fatalf("a damaged first line: %+v, %v; want an identity of its own", head, err)
	}
}

// A packed file evicted after the listing is named missing, and the search
// goes on with the older file.
func TestSearchSkipsAPackedFileThatIsGone(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active, gone, older := filepath.Join(dir, "audit.log"), filepath.Join(dir, "audit.log.2.gz"), filepath.Join(dir, "audit.log.1")
	for _, path := range []string{active, older} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := searchPaths(t.Context(), []string{active, gone, older}, nil, Query{}, 1, PageScan)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"audit.log.2"}; !slices.Equal(result.Missing, want) {
		t.Errorf("missing %q, want %q", result.Missing, want)
	}
	if want := []string{"audit.log", "audit.log.1"}; !slices.Equal(result.Searched, want) {
		t.Errorf("searched %q, want %q", result.Searched, want)
	}
}
