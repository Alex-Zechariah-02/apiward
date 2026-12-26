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
	for name, rename := range map[string]func(oldname, newname string) error{
		"rename that refuses a name": renameNew,
		"no such rename":             func(string, string) error { return unix.EINVAL },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			placeTwice(t, rename)
		})
	}
}

// placeTwice places a file at a free name and another at the same name.
func placeTwice(t *testing.T, rename func(oldname, newname string) error) {
	t.Helper()
	dir := t.TempDir()
	from, to := filepath.Join(dir, "new"), filepath.Join(dir, "current")
	if err := os.WriteFile(from, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	refuse := func(oldname, newname string) error {
		return &os.LinkError{Op: "link", Old: oldname, New: newname, Err: unix.EPERM}
	}
	if err := place(from, to, refuse, rename); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(from, []byte("newer"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := place(from, to, refuse, rename); !errors.Is(err, fs.ErrExist) {
		t.Errorf("placing over a file: %v, want %v", err, fs.ErrExist)
	}
	if got, err := os.ReadFile(to); err != nil || string(got) != "new" {
		t.Errorf("the placed file holds %q (%v), want the first content", got, err)
	}
}

// Another process finds the empty file and takes it for a damaged one before the
// rename: it cannot place its own, which the rename would replace.
func TestReplaceEmptyHoldsItsName(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	first, second, to := filepath.Join(dir, "first"), filepath.Join(dir, "second"), filepath.Join(dir, "current")
	if err := errors.Join(os.WriteFile(first, []byte("first"), 0o600), os.WriteFile(second, []byte("second"), 0o600)); err != nil {
		t.Fatal(err)
	}
	whole := func(data []byte) bool { return len(data) > 0 }
	placed := false
	err := replaceEmpty(first, to, func(oldpath, newpath string) error {
		if Discard(dir, "current", 16, whole) == nil {
			placed = replaceEmpty(second, to, os.Rename) == nil
		}
		return os.Rename(oldpath, newpath)
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(to); err != nil || placed || string(got) != "first" {
		t.Errorf("the file holds %q (%v), the second process placed its own %t; want the first alone", got, err, placed)
	}
	if err := replaceEmpty(second, to, os.Rename); !errors.Is(err, fs.ErrExist) {
		t.Errorf("placing over the first: %v, want %v", err, fs.ErrExist)
	}
}

// Another process discards the empty file before its maker locks it, and may
// place its own: the maker gives way.
func TestClaimNeedsItsOwnFile(t *testing.T) {
	t.Parallel()
	for name, other := range map[string]bool{"name free": false, "name taken": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "current")
			file, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := file.Close(); err != nil {
					t.Error(err)
				}
			})
			if err := claim(file, path); err != nil {
				t.Errorf("claiming the own file: %v", err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if other {
				if err := os.WriteFile(path, []byte("other"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := claim(file, path); err == nil {
				t.Error("claimed a name that holds no file of its own")
			}
			if _, err := os.Stat(path); (err == nil) != other {
				t.Errorf("the other process's file: %v, want it there %t", err, other)
			}
		})
	}
}

// Another process discards the empty file and places its own while the rename
// fails.
func TestReplaceEmptyKeepsAnotherFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	from, to := filepath.Join(dir, "new"), filepath.Join(dir, "current")
	fail := func(before func() error) func(string, string) error {
		return func(string, string) error { return errors.Join(before(), unix.EIO) }
	}
	if err := replaceEmpty(from, to, fail(func() error { return nil })); !errors.Is(err, unix.EIO) {
		t.Errorf("a failed rename: %v, want %v", err, unix.EIO)
	}
	if _, err := os.Stat(to); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the empty file is still there (%v)", err)
	}
	other := func() error { return errors.Join(os.Remove(to), os.WriteFile(to, []byte("other"), 0o600)) }
	if err := replaceEmpty(from, to, fail(other)); !errors.Is(err, unix.EIO) {
		t.Errorf("a failed rename beside another process: %v, want %v", err, unix.EIO)
	}
	if got, err := os.ReadFile(to); err != nil || string(got) != "other" {
		t.Errorf("the other process's file holds %q (%v), want it kept", got, err)
	}
}
