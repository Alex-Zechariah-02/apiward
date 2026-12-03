// Backup manifest publication and refusal to overwrite existing files.

package operator

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

type manifestProbe struct{ path string }

func (m manifestProbe) MarshalJSON() ([]byte, error) {
	if _, err := os.Lstat(m.path); !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("manifest path became visible during encoding: stat returned %w", err)
	}
	return []byte(`{"format":"gateway-backup-1"}`), nil
}

func TestManifestPublishedWhole(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "backup.manifest.json")
	if err := writeNewFile(path, manifestProbe{path}); err != nil {
		t.Fatal(err)
	}
	assertFile(t, path, "{\n  \"format\": \"gateway-backup-1\"\n}\n")
	if err := writeNewFile(path, "replacement"); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("writing over the existing manifest: %v", err)
	}
	assertFile(t, path, "{\n  \"format\": \"gateway-backup-1\"\n}\n")
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("manifest directory contains %v: %v", entries, err)
	}
}

func assertFile(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != want {
		t.Fatalf("%s contains %q, want %q", path, data, want)
	}
}
