// Output files: a retry after a kill finishes the pair; a foreign file stays untouched.

package openapi

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteRerunAfterKill(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out.json")
	report := filepath.Join(dir, "report.json")
	output := map[string]any{"operations": []any{}}
	reportValue := map[string]any{"mapped": 0}
	data, err := indent(output)
	if err != nil {
		t.Fatal(err)
	}
	reportData, err := indent(reportValue)
	if err != nil {
		t.Fatal(err)
	}
	temporary, err := stage(newFile{path: out, data: data})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Link(temporary, out); err != nil {
		t.Fatal(err)
	}

	if err := write(out, output, report, reportValue); err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		path string
		data []byte
	}{{path: out, data: data}, {path: report, data: reportData}} {
		written, err := os.ReadFile(want.path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(written, want.data) {
			t.Fatalf("%s = %q, want %q", want.path, written, want.data)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".out-") {
			t.Fatalf("temporary left behind: %s", entry.Name())
		}
	}
}

func TestWriteRefusesUnprovenOutput(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out.json")
	report := filepath.Join(dir, "report.json")
	value := map[string]any{"operations": []any{}}
	data, err := indent(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, data, 0o600); err != nil {
		t.Fatal(err)
	}

	err = write(out, value, report, value)
	if err == nil || !errors.Is(err, fs.ErrExist) {
		t.Fatalf("error %v, want the existing output refusal", err)
	}
	kept, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(kept, data) || exists(report) {
		t.Fatal("the existing output changed or the report was written")
	}
}

// A path that cannot be removed is named, and the paths after it still go.
func TestDiscardNamesWhatStays(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stuck, loose := filepath.Join(dir, "stuck"), filepath.Join(dir, "loose")
	if err := os.Mkdir(stuck, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(stuck, "child"), loose} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	err := discard([]string{stuck, loose})
	var left *fs.PathError
	if !errors.As(err, &left) || left.Path != stuck {
		t.Errorf("error %v, want one naming %s", err, stuck)
	}
	if exists(loose) {
		t.Error("the path after the failed one was kept")
	}
}
