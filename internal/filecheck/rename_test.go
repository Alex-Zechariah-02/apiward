// The contracts of Rename and Link on every platform: Rename replaces an
// existing file and leaves no file at the old name, also on a path past
// Windows's plain limit; Link keeps both.

package filecheck

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenameReplacesAnExistingFile(t *testing.T) {
	renameOver(t, t.TempDir())
}

func TestRenameOnALongPath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), strings.Repeat("d", 100), strings.Repeat("e", 100), strings.Repeat("f", 100))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	renameOver(t, dir)
}

func TestLinkKeepsAnExistingFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	from, to := filepath.Join(dir, "new"), filepath.Join(dir, "current")
	if err := os.WriteFile(from, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Link(from, to); err != nil {
		t.Fatal(err)
	}
	source, err := os.Stat(from)
	if err != nil {
		t.Fatal(err)
	}
	if linked, err := os.Stat(to); err != nil || !os.SameFile(source, linked) {
		t.Fatalf("the new name is not a link to the file: %v", err)
	}
	if err := Link(from, to); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("linking the same file again: %v, want %v", err, fs.ErrExist)
	}
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Link(from, other); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("linking over a file: %v, want %v", err, fs.ErrExist)
	}
	if got, err := os.ReadFile(other); err != nil || string(got) != "old" {
		t.Fatalf("the existing file holds %q, %v", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("the folder holds %v, want the three files alone", entries)
	}
}

func TestPlaceKeepsAnExistingFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	from, to := filepath.Join(dir, "new"), filepath.Join(dir, "current")
	if err := os.WriteFile(from, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Place(from, to); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("placing over a file: %v, want %v", err, fs.ErrExist)
	}
	if got, err := os.ReadFile(to); err != nil || string(got) != "old" {
		t.Fatalf("the existing file holds %q, %v", got, err)
	}
	other := filepath.Join(dir, "other")
	if err := Place(from, other); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(other); err != nil || string(got) != "new" {
		t.Fatalf("the placed file holds %q, %v", got, err)
	}
	if err := os.Remove(from); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("the folder holds %v, want the two files alone", entries)
	}
}

// A name near the limit of the file system leaves no room for a longer
// temporary name beside it.
func TestLinkTakesALongName(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	from := filepath.Join(dir, "new")
	if err := os.WriteFile(from, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Link(from, filepath.Join(dir, strings.Repeat("n", 240))); err != nil {
		t.Fatal(err)
	}
}

func renameOver(t *testing.T, dir string) {
	t.Helper()
	from, to := filepath.Join(dir, "new"), filepath.Join(dir, "current")
	if err := os.WriteFile(from, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Rename(from, to); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(to); err != nil || string(got) != "new" {
		t.Fatalf("renamed file holds %q, %v", got, err)
	}
	if _, err := os.Lstat(from); !os.IsNotExist(err) {
		t.Fatalf("the old name is still there: %v", err)
	}
}
