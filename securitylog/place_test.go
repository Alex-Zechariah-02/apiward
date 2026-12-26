// What a finished file may replace, and what stays.

package securitylog

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPlaceInReplacesOnlyTheFileRead(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		read, now string // the file at the name as the caller read it and as it is, "" for none
		want      error
	}{
		"free":             {},
		"taken since":      {now: "other", want: fs.ErrExist},
		"the file read":    {read: "old", now: "old"},
		"another file now": {read: "old", now: "new", want: ErrChanged},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			})
			put := func(file, text string) {
				t.Helper()
				if err := root.WriteFile(file, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			put("made", "whole")
			var old os.FileInfo
			if tc.read != "" {
				put("name", tc.read)
				if old, err = root.Lstat("name"); err != nil {
					t.Fatal(err)
				}
			}
			if tc.now != tc.read {
				put("other", tc.now)
				if err := root.Rename("other", "name"); err != nil {
					t.Fatal(err)
				}
			}
			made, err := root.Lstat("made")
			if err != nil {
				t.Fatal(err)
			}
			file, err := PlaceIn(root, "made", "name", old)
			if !errors.Is(err, tc.want) {
				t.Fatalf("publishing: %v, want %v", err, tc.want)
			}
			want := "whole"
			if tc.want != nil {
				want = tc.now
			}
			if data, err := root.ReadFile("name"); err != nil || string(data) != want {
				t.Errorf("the name holds %q (%v), want %q", data, err, want)
			}
			if _, err := root.Lstat("made"); errors.Is(err, fs.ErrNotExist) != (tc.want == nil) {
				t.Errorf("the temporary name: %v", err)
			}
			if tc.want == nil && Unchanged(made, file) != nil {
				t.Error("the file returned is not the one published")
			}
		})
	}
}

// Another folder at the path of the open one gets nothing.
func TestPlaceInStaysInTheOpenFolder(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("an open folder cannot be renamed")
	}
	dir := filepath.Join(t.TempDir(), "archive")
	if err := os.Mkdir(dir, 0o700); err != nil {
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
	if err := errors.Join(root.WriteFile("made", nil, 0o600), os.Rename(dir, dir+"-aside"), os.Mkdir(dir, 0o700)); err != nil {
		t.Fatal(err)
	}
	if _, err := PlaceIn(root, "made", "name", nil); err == nil {
		t.Error("a file was published through the path of another folder")
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Errorf("the other folder holds %v (%v), want nothing", left, err)
	}
}
