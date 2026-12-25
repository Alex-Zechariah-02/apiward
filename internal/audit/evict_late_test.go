// A late eviction: the log recovers between the pick of a file and its record.

package audit

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// A file picked for a refused write stays when the log recovers before the
// writer takes the eviction; a pick over a budget is still evicted then.
func TestRecoveryStopsALateEviction(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	a := OpenAudit(filepath.Join(dir, "audit.log"), Settings{MaxBytes: 1 << 20, MaxFiles: 8, WhenFull: FullRefuse, Append: true})
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	a.archive.halt(t.Context()) // evict belongs to one goroutine
	name := securitylog.RotatedName(a.path, time.Unix(0, 0))
	if err := os.WriteFile(name, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.spaceFails.Store(1)
	r := &archiver{live: dir, log: a, own: archiveOf(a.path, ""), ctx: t.Context()}
	picked := securitylog.Eviction{File: securitylog.File{Name: filepath.Base(name), Dir: dir, Bytes: 3}, Reason: evictPressure, Seen: 1}
	a.spaceSettled.Store(1) // the recovery between the pick and its record
	if err := r.evict(picked); err == nil {
		t.Error("a recovered failure still evicted")
	}
	if _, err := os.Stat(name); err != nil {
		t.Fatalf("the picked file: %v", err)
	}
	picked.Reason, picked.Seen = evictLog, 0
	if err := r.evict(picked); err != nil {
		t.Fatalf("an eviction over the budget: %v", err)
	}
	if _, err := os.Stat(name); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the file over the budget: %v, want it gone", err)
	}
}
