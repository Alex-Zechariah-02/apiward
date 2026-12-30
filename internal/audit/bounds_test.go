// Audit log bounds at their exact values: rotation at the size bound, the
// first batch of an empty file, the live folder's bound with the active file
// counted, the free-space floor of a released reserve, and tombstones no
// reader needs.

package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// The first two batches have identical lengths under a fixed clock, including
// their trailers. Only the second can cause a rotation.
func TestRotationAtSizeBound(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		for _, tc := range []struct {
			past int64
			want int
		}{{0, 0}, {1, 1}} {
			a := recoveryLog(t)
			length := recoverySeed(t, a)
			a.maxBytes = 2*length - tc.past
			recoverySeed(t, a)
			if got := len(rotated(t, a.path)); got != tc.want {
				t.Errorf("a batch ending %d bytes past the bound left %d rotated files, want %d", tc.past, got, tc.want)
			}
		}
	})
}

// A file passes its bound only by the batch that began it: the next batch goes
// into another file.
func TestLargeBatchFillsItsOwnFile(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	a.maxBytes = 1
	batch := make([]*auditEntry, BatchSize)
	for i := range batch {
		batch[i] = recoveryEntry(a, RequestAdmitted, "")
	}
	for range 2 {
		if err := a.writeBatch(batch, internalBatch); err != nil {
			t.Fatal(err)
		}
	}
	files := rotated(t, a.path)
	if len(files) != 1 || len(fileEvents(t, files[0])) != BatchSize || len(fileEvents(t, a.path)) != BatchSize+1 {
		t.Fatalf("two batches past the bound left %d rotated files, want one with the first batch", len(files))
	}
}

func TestOpenAuditOpenerErrorFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	a := openWith(path, Settings{MaxBytes: 1 << 20, MaxFiles: 4}, func(string, int, os.FileMode) (*os.File, error) {
		return nil, os.ErrPermission
	})
	// The log keeps its lock and goes on trying until it is closed.
	defer finish(t, a)
	if !a.Failed() || a.OpenErr() == nil {
		t.Fatalf("failed=%v openErr=%v, want failed log", a.Failed(), a.OpenErr())
	}
}

// A log whose bound is smaller than its first batch writes that batch to the
// empty active file instead of rotating the empty file away.
func TestFirstBatchOverBoundStaysInEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	a := OpenAudit(path, Settings{MaxBytes: 1, MaxFiles: 64})
	if acknowledged := commitN(a, 3); acknowledged != 3 {
		t.Fatalf("%d of 3 commits over the bound acknowledged", acknowledged)
	}
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	files, err := RotatedFiles(path, "")
	if err != nil || len(files) == 0 {
		t.Fatalf("rotated files %v, %v", files, err)
	}
	for _, f := range files {
		if f.Bytes == 0 {
			t.Fatalf("rotated file %s is empty", f.Name)
		}
	}
}

// The active folder's bound counts the active file: rotated files that fit
// the bound alone are over it once the active file is added.
func TestLiveBoundCountsActiveFile(t *testing.T) {
	dir := t.TempDir()
	a := recoveryLog(t)
	recoverySeed(t, a)
	// The rotated files alone fill the bound of two files exactly.
	size := a.snapshot().active
	a.maxBytes, a.maxFiles = size, 2
	r := &archiver{live: dir, log: a, own: archiveOf(a.path, ""), ctx: t.Context()}
	files := []securitylog.File{{Name: "a", Dir: dir, Bytes: size}, {Name: "b", Dir: dir, Bytes: size}}
	if got := r.overLive(files, 0, 0); got != securitylog.Take(0, 0) {
		t.Fatalf("three files of %d bytes, one active, under a bound of two: picked %+v, want %+v", size, got, securitylog.Take(0, 0))
	}
}

// While a reserve is released, a disk must also have twice the reserve free;
// a fully held reserve sets no such floor.
func TestPressureFloorWhileReserveReleased(t *testing.T) {
	dir := t.TempDir()
	r := &archiver{live: dir, dir: t.TempDir(), log: &AuditLog{}, ctx: t.Context()}
	files := []securitylog.File{{Name: "a", Dir: dir, Bytes: 1}}
	holdHugeReserve(r)
	if got := r.underPressure(files, 0); got != (securitylog.Choice{}) {
		t.Fatalf("held reserve: picked %+v, want none", got)
	}
	r.held.Store(r.reserve - 1)
	if got := r.underPressure(files, 0); got != securitylog.Take(0, 0) {
		t.Fatalf("released reserve below twice its size free: picked %+v, want %+v", got, securitylog.Take(0, 0))
	}
}

// With no rotated file present, every tombstone is one no reader needs.
func TestSweepRemovesUnneededTombstones(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	a := OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 4, Storage: Storage{Archive: filepath.Join(dir, "archive")}})
	t.Cleanup(func() { a.Close(context.Background()) })
	if err := tombstone(dir, "audit-gone.log"); err != nil {
		t.Fatal(err)
	}
	a.archive.sweep(nil)
	if names, err := Tombstones(path); err != nil || len(names) != 0 {
		t.Fatalf("tombstones after a sweep: %v (%v)", names, err)
	}
}
