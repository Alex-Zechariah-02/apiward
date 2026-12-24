// An eviction whose clean-up of an older tombstone fails.

package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestStuckTombstoneKeepsTheEviction(t *testing.T) {
	t.Parallel()
	a, path, archive := archiving(t, Settings{MaxBytes: 4 << 10, MaxFiles: 64})
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	commitUntil(t, a, func() bool { return len(stored(t, path, archive, archive)) >= 1 })
	a.archive.halt(t.Context())
	a.archive.ctx = t.Context()
	live := filepath.Dir(path)
	commitUntil(t, a, func() bool { return len(stored(t, path, "", live)) >= 1 })
	oldest := stored(t, path, "", live)[0]
	// A folder with content in the tombstone's place cannot be removed.
	stuck := filepath.Join(live, named(t, oldest)+evictedSuffix)
	if err := os.MkdirAll(filepath.Join(stuck, "content"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := a.archive.evictHidden(securitylog.Eviction{File: oldest, Reason: evictLog}); err != nil {
		t.Errorf("the eviction failed after its file was gone: %v", err)
	}
	if fileExists(oldest.Path()) || a.evictions.Load() != 1 {
		t.Errorf("evicted %d files, want the oldest alone", a.evictions.Load())
	}
}
