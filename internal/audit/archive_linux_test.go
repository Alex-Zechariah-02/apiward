// Linux archive folder test: a folder the gateway can write to but not list.

//go:build linux

package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// An archive folder that takes writes but cannot be listed would hide the
// files moved there from the archive budget and from eviction: it is marked
// unavailable, and rotated files stay compressed in the log folder.
func TestUnlistableArchiveIsUnavailable(t *testing.T) {
	dir := t.TempDir()
	path, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
	// Write and search without read: files can be created but not listed.
	if err := os.Mkdir(archive, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(archive, 0o700) })
	a := OpenAudit(path, Settings{MaxBytes: 4 << 10, MaxFiles: 8, WhenFull: FullEvict, Storage: Storage{Archive: archive}})
	t.Cleanup(func() { a.Close(context.Background()) })
	commitUntil(t, a, func() bool {
		for _, f := range stored(t, path, archive, dir) {
			if f.Packed {
				return true
			}
		}
		return false
	})
	if state, _ := a.Archive(); state.Usable {
		t.Fatal("an archive folder that cannot be listed is reported usable")
	}
}
