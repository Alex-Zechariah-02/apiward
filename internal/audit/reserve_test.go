// The reserve files: both are made at their split sizes, a released reserve
// is made again, and a missing reserve is never released.

package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReserveReleasedAndRemade(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
	a := OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 8, WhenFull: FullEvict, Storage: Storage{Archive: archive, Reserve: 64 << 10}})
	t.Cleanup(func() { a.Close(context.Background()) })
	reserve := reserveName(path)
	evictReserve := evictReserveName(path)
	waitFor(t, time.Now().Add(10*time.Second), "both reserves", func() bool { return fileExists(reserve) && fileExists(evictReserve) })
	if info, err := os.Stat(reserve); err != nil || info.Size() != 32<<10 {
		t.Fatalf("general reserve %v (%v)", info, err)
	}
	if info, err := os.Stat(evictReserve); err != nil || info.Size() != 32<<10 {
		t.Fatalf("eviction reserve %v (%v)", info, err)
	}
	// The archiver can remake the reserve at once, so "not released twice" is
	// checked on a log without one.
	if !a.releaseReserve() {
		t.Fatal("the reserve was not released")
	}
	over := time.Now().Add(-2 * defaultReservePause)
	a.archive.released.Store(&over)
	a.archive.signal()
	waitFor(t, time.Now().Add(10*time.Second), "the reserve made again", func() bool { return fileExists(reserve) })
	if missing := (&AuditLog{reservePath: filepath.Join(dir, "missing.reserve")}); missing.releaseReserve() {
		t.Fatal("a missing reserve was released")
	}
}
