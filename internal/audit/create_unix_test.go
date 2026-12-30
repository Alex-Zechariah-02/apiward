//go:build !windows

// The moment between the last look at the folder and the new active file.

package audit

import (
	"path/filepath"
	"testing"
	"testing/synctest"
)

// A repair closes and renames files after its first look at the folder. Another folder
// that stands there by then gets no file.
func TestCreateLeavesAnotherFolderAlone(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "log")
		makeFolder(t, dir)
		a := openTest(t, filepath.Join(dir, "audit.log"), Settings{}, nil, true)
		defer finish(t, a)
		a.turn.Lock()
		defer a.turn.Unlock()
		back := swapped(t, dir)
		file, err := a.create()
		back()
		if err == nil {
			t.Errorf("a new active file in another folder, want none (close: %v)", file.Close())
		}
	})
}
