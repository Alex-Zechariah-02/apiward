// A file opened in an open folder is checked once it is open.

package filecheck

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenInRefusesAFolder(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "folder"), 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	file, _, err := OpenIn(root, "folder")
	if !errors.Is(err, ErrNotRegular) {
		t.Errorf("opening a folder: %v, want %v", err, ErrNotRegular)
	}
	if file != nil {
		err = file.Close()
	} else {
		err = nil
	}
	if err := errors.Join(err, root.Close()); err != nil {
		t.Error(err)
	}
}
