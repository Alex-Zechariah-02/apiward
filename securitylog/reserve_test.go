// Reserve files: the budget split, a reserve made whole through its
// temporary file, and a removal that keeps the refill pause's time.

package securitylog_test

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestSplitReserve(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ budget, general, evict int64 }{
		{0, 0, 0}, {-1, 0, 0}, {3, 2, 1}, {1 << 20, 1 << 19, 1 << 19},
		{1<<20 + 1, 1<<19 + 1, 1 << 19}, {2<<20 - 1, 1 << 20, 1<<20 - 1}, {2 << 20, 1 << 20, 1 << 20}, {2<<20 + 1, 1<<20 + 1, 1 << 20},
		{64 << 20, 63 << 20, 1 << 20},
	} {
		if general, evict := securitylog.SplitReserve(tc.budget); general != tc.general || evict != tc.evict {
			t.Errorf("SplitReserve(%d) = %d, %d, want %d, %d", tc.budget, general, evict, tc.general, tc.evict)
		}
	}
}

func TestMakeReserve(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "orders.reserve")
	if err := os.WriteFile(path+".tmp", []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	size := int64(3<<20 + 5)
	if err := securitylog.MakeReserve(t.Context(), path, size); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || int64(len(data)) != size || !bytes.Equal(data, make([]byte, size)) {
		t.Fatalf("reserve of %d bytes, zero-filled: %d bytes, %v", size, len(data), err)
	}
	if _, err := os.Stat(path + ".tmp"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("temporary left: %v", err)
	}
}

func TestRemoveReserve(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "orders.reserve")
	if err := securitylog.MakeReserve(t.Context(), path, 8); err != nil {
		t.Fatal(err)
	}
	var released atomic.Pointer[time.Time]
	before := time.Now()
	if removed, err := securitylog.RemoveReserve(path, &released); !removed || err != nil {
		t.Fatalf("RemoveReserve = %v, %v", removed, err)
	}
	if at := released.Load(); at == nil || at.Before(before) {
		t.Fatalf("release time %v, want one at or after %v", at, before)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("reserve still there: %v", err)
	}
	kept := released.Load()
	if removed, err := securitylog.RemoveReserve(path, &released); removed || err != nil || released.Load() != kept {
		t.Fatalf("a missing reserve: %v, %v, release time %v, want %v", removed, err, released.Load(), kept)
	}
	if removed, err := securitylog.RemoveReserve("", &released); removed || err != nil {
		t.Fatalf("no reserve path: %v, %v", removed, err)
	}
}

// A negative size is refused before the file system is touched: no reserve
// file and no temporary is left.
func TestMakeReserveRefusesNegativeSize(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "orders.reserve")
	if err := securitylog.MakeReserve(t.Context(), path, -1); err == nil {
		t.Fatal("a negative size made a reserve")
	}
	for _, name := range []string{path, path + ".tmp"} {
		if _, err := os.Stat(name); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s is there or its stat failed: %v", name, err)
		}
	}
}

// A failed unlink restores the release time it swapped in: the refill
// pause does not start for a reserve that is still there.
func TestRemoveReserveKeepsTimeOnFailedUnlink(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "orders.reserve")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "held"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var released atomic.Pointer[time.Time]
	stored := time.Now()
	released.Store(&stored)
	removed, err := securitylog.RemoveReserve(path, &released)
	if removed || err == nil {
		t.Fatalf("RemoveReserve on a folder that holds a file = %v, %v", removed, err)
	}
	if released.Load() != &stored {
		t.Fatal("the release time moved for a reserve that is still there")
	}
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		t.Fatalf("the folder is gone: %v", err)
	}
}

func TestMakeReserveStopsWithContext(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := securitylog.MakeReserve(ctx, filepath.Join(dir, "audit.reserve"), 4<<20); !errors.Is(err, context.Canceled) {
		t.Errorf("MakeReserve after the stop = %v, want context.Canceled", err)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Errorf("files left = %v, %v, want none", left, err)
	}
}
