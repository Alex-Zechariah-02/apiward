// A new file whose folder cannot be synced is taken back.

package operator

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestUnsyncedNewFileIsRemoved(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root reads every folder")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "backup.manifest.json")
	// Files can be made here, but the folder cannot be opened for its sync.
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Error(err)
		}
	})
	if err := writeNewFile(path, "x"); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("writeNewFile: %v, want the refused sync", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the file stayed: %v", err)
	}
}
