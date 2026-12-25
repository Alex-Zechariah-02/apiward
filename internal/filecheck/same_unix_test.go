//go:build unix

// A path through a link to the folder names the same file.

package filecheck

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWithinFollowsLinks(t *testing.T) {
	t.Parallel()
	dir, link := t.TempDir(), filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if !Within(filepath.Join(link, "note", "below"), filepath.Join(dir, "note")) {
		t.Error("a path through a link is not found below the file")
	}
}
