// A cancelled archiver pass stops before probing, making reserves or evicting.

package audit

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestArchiverPassStopsWhenCancelled(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	archive := filepath.Join(dir, "archive")
	a := OpenAudit(filepath.Join(dir, "audit.log"), Settings{
		MaxBytes: 64 << 10,
		MaxFiles: 4,
		WhenFull: FullEvict,
		Storage: Storage{
			Archive: archive,
			Reserve: 2 << 20,
		},
	})
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	// Stop the background archiver so we can drive pass() deterministically.
	if !a.archive.halt(t.Context()) {
		t.Fatal("halt did not finish")
	}
	// Remove the archive folder and reserves; a cancelled pass must not probe
	// the archive (which would flip usable to false) or touch the reserve folder.
	if err := os.RemoveAll(archive); err != nil {
		t.Fatal(err)
	}
	for _, reserve := range []string{a.reservePath, a.evictReservePath} {
		if err := os.Remove(reserve); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
	}
	a.archive.usable.Store(true)
	a.archive.held.Store(2 << 20)

	a.archive.pass()

	if !a.archive.usable.Load() {
		t.Fatal("cancelled pass probed the archive and flipped usable to false")
	}
	if got := a.archive.held.Load(); got != 2<<20 {
		t.Fatalf("cancelled pass updated held to %d, want unchanged %d", got, 2<<20)
	}
}
