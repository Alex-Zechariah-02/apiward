// Backward log scanning stops at a budget cut and rejects short reads.

package monitor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

func scanPath(ctx context.Context, path string, end, floor int64, budget *int64, visit func([]byte, int64) bool) (int64, bool, error) {
	file, err := audit.OpenLog(path)
	if err != nil {
		return 0, false, err
	}
	stop, stopped, err := scanLinesBackward(ctx, file, end, floor, budget, visit)
	return stop, stopped, errors.Join(err, file.Close())
}

func writeMultiWindowLines(t *testing.T, path string) (prefixBytes int64, firstLine, lastLine string) {
	t.Helper()
	var buf bytes.Buffer
	firstLine = "line-first-00000000"
	buf.WriteString(firstLine + "\n")
	buf.WriteString("line-second-0000000\n")
	// Fill past one securityLogWindow so backward scanning reads two windows
	// and reuses its buffer for the earlier prefix.
	target := securityLogWindow + 256
	for i := 0; buf.Len() < target; i++ {
		fmt.Fprintf(&buf, "filler-%08d-%048d\n", i, i)
	}
	lastLine = "line-last-99999999"
	buf.WriteString(lastLine + "\n")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	prefixBytes = int64(buf.Len()) - securityLogWindow
	return prefixBytes, firstLine, lastLine
}

func TestScanLinesBackwardStopsOnBudgetCut(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	content := append([]byte("first\n"), bytes.Repeat([]byte("x"), 100)...)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	budget := int64(10)
	visited := 0
	stop, stopped, err := scanPath(t.Context(), path, -1, 0, &budget, func([]byte, int64) bool {
		visited++
		return false
	})
	end := int64(len(content))
	if err != nil {
		t.Fatalf("budget-cut scan: %v", err)
	}
	if !stopped || stop != end {
		t.Fatalf("budget-cut scan stopped %v at %d, want true at %d", stopped, stop, end)
	}
	if budget != 0 || visited != 0 {
		t.Fatalf("budget-cut scan left budget %d and visited %d lines", budget, visited)
	}
}

func TestScanLinesBackwardRejectsShortRead(t *testing.T) {
	t.Parallel()
	t.Run("complete multi-window file", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "audit.log")
		_, firstLine, lastLine := writeMultiWindowLines(t, path)
		budget := int64(securityLogWindow * 4)
		var firstSeen, lastSeen string
		var count int
		_, stopped, err := scanPath(t.Context(), path, -1, 0, &budget, func(line []byte, _ int64) bool {
			if count == 0 {
				firstSeen = string(line)
			}
			lastSeen = string(line)
			count++
			return false
		})
		if err != nil || stopped {
			t.Fatalf("complete scan: stopped=%v err=%v", stopped, err)
		}
		if firstSeen != lastLine || lastSeen != firstLine {
			t.Fatalf("visited endpoints %q .. %q, want %q .. %q", firstSeen, lastSeen, lastLine, firstLine)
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
			path := filepath.Join(t.TempDir(), "audit.log")
			prefixBytes, _, lastLine := writeMultiWindowLines(t, path)
			budget := int64(securityLogWindow * 4)
			truncated := false
			var extraLines []string
			_, _, err := scanPath(t.Context(), path, -1, 0, &budget, func(line []byte, lineStart int64) bool {
				if !truncated {
					if string(line) != lastLine {
						t.Errorf("first visited line %q, want %q", string(line), lastLine)
					}
					var target int64
					if tc.ratio > 0 {
						target = prefixBytes / tc.ratio
					}
					if err := os.Truncate(path, target); err != nil {
						t.Fatalf("truncate: %v", err)
					}
					truncated = true
					return false
				}
				if lineStart < prefixBytes {
					extraLines = append(extraLines, string(line))
				}
				return false
			})
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("short read error = %v, want %v (extra prefix lines visited: %d)", err, io.ErrUnexpectedEOF, len(extraLines))
			}
			if len(extraLines) != 0 {
				t.Fatalf("visited %d lines from short-read prefix: %v", len(extraLines), extraLines)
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
