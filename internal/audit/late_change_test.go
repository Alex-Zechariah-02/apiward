// What changes while the log works on its files: another file takes the active
// path, a write is refused before a deletion, or a pass fills the archive.

package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestRotationKeepsForeignActive(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	a := OpenAudit(filepath.Join(dir, "audit.log"), Settings{MaxBytes: 64 << 10, MaxFiles: 4, WhenFull: FullRefuse, Append: true})
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	if err := a.Commit(t.Context(), Event{Kind: RequestAdmitted, RequestID: "seed"}); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(other)
	if err != nil {
		t.Fatal(err)
	}
	// Windows keeps an open file at its path, so the log's note of its file changes instead.
	own := a.activeInfo
	a.activeInfo = info
	if err := a.rotate(); err == nil {
		t.Error("a file that is not the log's own was rotated")
	}
	if now, err := os.Lstat(a.path); err != nil || !os.SameFile(now, own) {
		t.Fatalf("the file at the active path after the rotation: %v", err)
	}
	a.activeInfo = own
	if err := a.reopen(); err != nil {
		t.Fatal(err)
	}
}

// An eviction over a budget does not answer a write refused for want of space.
func TestBudgetEvictionLeavesPressurePending(t *testing.T) {
	t.Parallel()
	// The bubble's clock stands still while the test works, so the log does not recover meanwhile.
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		a := OpenAudit(filepath.Join(dir, "audit.log"), Settings{MaxBytes: 64 << 10, MaxFiles: 8, WhenFull: FullEvict, Append: true})
		t.Cleanup(func() {
			a.moveHealth(healthNoSpace, healthWriting)
			if err := a.Close(context.Background()); err != nil {
				t.Errorf("Close: %v", err)
			}
		})
		var files []securitylog.File
		for i := range 2 {
			name := securitylog.RotatedName(a.path, time.Unix(int64(100*i), 0))
			if err := os.WriteFile(name, []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			files = append(files, securitylog.File{Name: filepath.Base(name), Dir: dir, Bytes: 3})
		}
		r := newArchiver(a, Storage{})
		t.Cleanup(r.cancel)
		a.markSpace()
		a.spaceFails.Store(1)
		if err := r.evict(securitylog.Eviction{File: files[0], Reason: evictLog}); err != nil {
			t.Fatal(err)
		}
		if got := r.underPressure(files[1:], r.spaceSeen); got != securitylog.Take(0, 1) {
			t.Errorf("pick for the refused write = %+v, want index 0 seen 1", got)
		}
	})
}

// The files that a pass has just archived count in its own eviction.
func TestPassEvictsWhatItArchived(t *testing.T) {
	t.Parallel()
	path, r := archivePass(t, Storage{ArchiveBytes: 1, MinFree: 1})
	r.log.evict = true
	saveRotated(t, path+".1", []byte("{\"kind\":\"request.admitted\"}\n"))
	r.pass()
	if left := append(stored(t, path, r.dir, r.dir), stored(t, path, r.dir, r.live)...); len(left) != 0 {
		t.Errorf("files after the pass = %v, want none in an archive of one byte", left)
	}
}
