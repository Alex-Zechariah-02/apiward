// A full log refuses every counted record until its folder has room, and a
// space failure the log recovered from triggers no eviction later.

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestFullLogRefusesRecordsThatStillFit(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	a := OpenAudit(path, Settings{MaxBytes: 4 << 10, MaxFiles: 2})
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Errorf("closing the log: %v", err)
		}
	})
	commitUntil(t, a, func() bool {
		_, _, files, _ := a.Usage()
		return files == 2
	})
	active, limit, _, _ := a.Usage()
	// A subject as long as the room left cannot fit with its record around it.
	large := Event{Kind: RequestAdmitted, Subject: strings.Repeat("s", int(limit-active))}
	if err := a.Commit(context.Background(), large); err == nil || !a.Failed() {
		t.Fatalf("a record needing a rotation into a full folder: %v, failed %v", err, a.Failed())
	}
	if err := a.Commit(context.Background(), Event{Kind: RequestAdmitted}); err == nil {
		t.Fatal("a full log acknowledged a record while it reports itself failed")
	}
	moved := rotated(t, path)[0]
	if err := os.Rename(moved, filepath.Join(t.TempDir(), filepath.Base(moved))); err != nil {
		t.Fatal(err)
	}
	if err := a.Commit(context.Background(), Event{Kind: RequestAdmitted}); err != nil || a.Failed() {
		t.Fatalf("after the rotated file was moved away: %v, failed %v", err, a.Failed())
	}
}

func TestRecoveredSpaceFailureEvictsNothing(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	recoverySeed(t, a)
	if err := a.rotate(); err != nil {
		t.Fatal(err)
	}
	if err := a.enterNoSpace(diskFullError()); !errors.Is(err, errNoSpace) {
		t.Fatal(err)
	}
	a.retrySpace()
	if a.currentHealth() != healthWriting {
		t.Fatalf("space retry left health %d, want writing", a.currentHealth())
	}
	// A replacement begun just now keeps failWrite from replacing the file at once.
	a.replaced = time.Now()
	if err := a.failWrite(syscall.EIO, "sync_failed"); !errors.Is(err, errDown) {
		t.Fatal(err)
	}
	files, err := RotatedFiles(a.path, "")
	if err != nil || len(files) != 1 {
		t.Fatalf("rotated files %v (%v), want one", files, err)
	}
	r := &archiver{live: filepath.Dir(a.path), log: a, own: archiveOf(a.path, ""), ctx: t.Context()}
	if got := r.underPressure(files, 0); got != (securitylog.Choice{}) {
		t.Fatalf("a space failure the log recovered from picked file %+v after an unrelated failure", got)
	}
}
