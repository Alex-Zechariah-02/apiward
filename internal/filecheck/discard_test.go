// Discard deletes a damaged file only: not one that is whole, nor while another
// process judges it.

package filecheck

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDiscardDeletesDamagedFilesOnly(t *testing.T) {
	t.Parallel()
	whole := []byte("whole")
	keep := func(data []byte) bool { return bytes.Equal(data, whole) }
	for name, tc := range map[string]struct {
		content string
		locked  bool
		stays   bool
		refused bool
	}{
		"damaged":        {content: "half"},
		"whole":          {content: string(whole), stays: true},
		"held elsewhere": {content: "half", locked: true, stays: true, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, "mark")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.locked {
				// As Discard opens it, so that only the lock keeps the file.
				root, err := os.OpenRoot(dir)
				if err != nil {
					t.Fatal(err)
				}
				other, err := root.OpenFile("mark", os.O_RDWR, 0)
				if err != nil {
					t.Fatal(errors.Join(err, root.Close()))
				}
				defer func() {
					if err := errors.Join(other.Close(), root.Close()); err != nil {
						t.Error(err)
					}
				}()
				if err := lock(other); err != nil {
					t.Fatal(err)
				}
			}
			if err := Discard(dir, "mark", 64, keep); (err != nil) != tc.refused {
				t.Errorf("Discard: %v, want an error: %t", err, tc.refused)
			}
			// A locked file stays readable.
			if data, err := os.ReadFile(path); (err == nil) != tc.stays || tc.stays && string(data) != tc.content {
				t.Errorf("the file holds %q (%v), want it kept: %t", data, err, tc.stays)
			}
		})
	}
	if err := Discard(t.TempDir(), "mark", 64, keep); err != nil {
		t.Errorf("a missing file: %v", err)
	}
}
