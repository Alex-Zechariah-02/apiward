// The check before a deletion agrees with the deletion and deletes nothing.

package filecheck_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

func TestDeletableTellsWhetherADeletionWorks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "held")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	// os.Create does not share deletion on Windows; elsewhere the folder's mode decides.
	free := file.Close
	if runtime.GOOS != "windows" {
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if os.Geteuid() == 0 {
			t.Skip("root ignores the folder's mode bits")
		}
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		free = func() error { return os.Chmod(dir, 0o700) }
	}
	refused, removed := filecheck.Deletable(path), os.Remove(path)
	if err := free(); err != nil {
		t.Fatal(err)
	}
	if refused == nil || removed == nil {
		t.Errorf("a held file: check %v, deletion %v; want both refused", refused, removed)
	}
	if err := filecheck.Deletable(path); err != nil {
		t.Errorf("a free file: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Errorf("deleting the free file: %v", err)
	}
}
