//go:build linux

// Eviction on Linux when a failed write cannot be truncated back to safety.

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestEvictionWriteMeetsFullDisk(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	evictReserve := evictReserveName(path)
	if err := os.WriteFile(evictReserve, make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	var opens atomic.Int32
	var reserveHeld atomic.Bool
	opener := func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if opens.Add(1) == 2 {
			// The reserve must still be held when the write that fails opens its file.
			reserveHeld.Store(fileExists(evictReserve))
			return os.OpenFile("/dev/full", os.O_WRONLY, 0)
		}
		return os.OpenFile(name, flag, perm)
	}
	a := openAuditWith(path, Settings{MaxBytes: 1, MaxFiles: 8, WhenFull: FullEvict, Storage: Storage{Reserve: 64 << 10}}, withOpener(opener))
	t.Cleanup(func() { a.Close(context.Background()) })
	if err := a.Commit(context.Background(), Event{Kind: "request.admitted", RequestID: "seed"}); err != nil {
		t.Fatalf("seed commit: %v", err)
	}
	// /dev/full refuses both the write and the rollback, so retrying on
	// the same handle cannot establish durability.
	err := a.commitEviction(context.Background(), Event{Kind: "audit.evicted", File: "audit-1.log", Reason: evictPressure}, 0)
	if !errors.Is(err, errDown) {
		t.Fatalf("eviction with failed rollback: %v, want %v", err, errDown)
	}
	if a.Failed() || a.Recoveries() != 1 {
		t.Fatalf("failed rollback left unavailable = %v, recoveries = %d", a.Failed(), a.Recoveries())
	}
	if !reserveHeld.Load() {
		t.Fatal("eviction reserve was released before the write failed")
	}
	if !fileExists(evictReserve) {
		t.Fatal("failed rollback spent the eviction reserve")
	}
}
