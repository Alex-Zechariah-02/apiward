// Temporary files keep to names of their own form.

package securitylog

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProbeSparesOtherFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const left = ".probe.12.tmp"
	// The last one may be the test of another process that runs now.
	for _, name := range []string{left, ".probe", ".probe.tmp", ".probe.notes.tmp", ".probe.34.tmp"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("text"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * probeAge)
	if err := os.Chtimes(filepath.Join(dir, left), old, old); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := Probe(root); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 4 {
		t.Errorf("the folder holds %v (%v), want all but the leftover %s", entries, err, left)
	}
	for _, entry := range entries {
		if data, err := os.ReadFile(filepath.Join(dir, entry.Name())); err != nil || string(data) != "text" {
			t.Errorf("%s holds %q (%v), want it unchanged", entry.Name(), data, err)
		}
	}
}
