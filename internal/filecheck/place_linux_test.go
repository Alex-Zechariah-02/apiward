// Place where the file system has no hard links.

package filecheck

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPlaceWithoutHardLinks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	from, to := filepath.Join(dir, "new"), filepath.Join(dir, "current")
	if err := os.WriteFile(from, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	refuse := func(oldname, newname string) error {
		return &os.LinkError{Op: "link", Old: oldname, New: newname, Err: unix.EPERM}
	}
	if err := place(from, to, refuse); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(from, []byte("newer"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := place(from, to, refuse); !errors.Is(err, fs.ErrExist) {
		t.Errorf("placing over a file: %v, want %v", err, fs.ErrExist)
	}
	if got, err := os.ReadFile(to); err != nil || string(got) != "new" {
		t.Errorf("the placed file holds %q (%v), want the first content", got, err)
	}
}
