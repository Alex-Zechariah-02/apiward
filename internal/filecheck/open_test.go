// An open file can go: its rename and its deletion do not wait for the reader.

package filecheck

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenFileCanGo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(path, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, _, err := OpenRegular(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}()
	moved := path + ".moved"
	if err := os.Rename(path, moved); err != nil {
		t.Errorf("rename: %v", err)
	}
	if err := os.Remove(moved); err != nil {
		t.Errorf("deletion: %v", err)
	}
	if data, err := io.ReadAll(file); err != nil || string(data) != "abc" {
		t.Errorf("read %q, %v", data, err)
	}
}
