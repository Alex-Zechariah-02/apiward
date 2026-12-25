// Paths that name a file or lie below it, as the file system compares them.

package filecheck

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestWithinComparesAsTheFileSystem(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := filepath.Join(dir, "audit.log.archive")
	for name, tc := range map[string]struct {
		path string
		want bool
	}{
		"the file":          {file, true},
		"below it":          {filepath.Join(file, "2026", "12"), true},
		"another case":      {filepath.Join(dir, "Audit.LOG.archive", "2026"), runtime.GOOS == "windows"},
		"a longer name":     {file + "s", false},
		"its folder":        {dir, false},
		"in another folder": {filepath.Join(t.TempDir(), "audit.log.archive"), false},
	} {
		if got := Within(tc.path, file); got != tc.want {
			t.Errorf("%s: %t, want %t", name, got, tc.want)
		}
	}
}
