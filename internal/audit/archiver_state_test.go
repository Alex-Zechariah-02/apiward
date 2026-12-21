// Archiver state publication: the first probe decides usability before readers
// can ask, and a released reserve lowers the held reading before eviction.

package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestNewArchiverProbesBeforePublishingUsable(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	log := &AuditLog{path: filepath.Join(dir, "audit.log"), opener: os.OpenFile}

	blocked := newArchiver(log, Settings{Storage: Storage{Archive: filepath.Join(blocker, "archive")}})
	t.Cleanup(blocked.cancel)
	if blocked.usable.Load() {
		t.Fatal("an archive folder under a regular file probed usable")
	}

	creatable := newArchiver(log, Settings{Storage: Storage{Archive: filepath.Join(dir, "archive")}})
	t.Cleanup(creatable.cancel)
	if !creatable.usable.Load() {
		t.Fatal("a creatable archive folder probed unusable")
	}
}

func TestReleasedReserveFloorAppliesInSamePass(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	settings := Settings{
		MaxBytes: 1 << 20,
		MaxFiles: 4,
		WhenFull: FullEvict,
		Append:   true,
		Storage:  Storage{Archive: filepath.Join(blocker, "archive"), Reserve: 8 << 10},
	}
	log := OpenAudit(path, settings)
	t.Cleanup(func() {
		if err := log.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	log.archive.halt(context.Background())
	r := newArchiver(log, settings)
	t.Cleanup(r.cancel)
	r.keepReserve()
	if err := os.Remove(log.reservePath); err != nil {
		t.Fatal(err)
	}

	source := path + ".1"
	line := []byte(`{"time":"2026-01-01T00:00:00Z","kind":"request.admitted"}` + "\n")
	if err := os.WriteFile(source, line, 0o600); err != nil {
		t.Fatal(err)
	}
	packed, err := pack(source, dir, unboundedArchive)
	if err != nil {
		t.Fatal(err)
	}
	if packed.Archived == 0 {
		t.Fatal("the compressed rotated file is empty")
	}
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}

	r.minFree = 0
	r.reserve = 1 << 50
	r.generalReserve = 1 << 50
	r.pause = time.Hour
	r.held.Store(r.reserve)
	released := time.Now()
	r.released.Store(&released)
	r.pass()

	stored := source + securitylog.PackedSuffix
	if fileExists(stored) {
		t.Fatal("the rotated file survived disk-pressure eviction")
	}
	if r.pressure.Load() != 1 {
		t.Fatalf("pressure evictions = %d, want 1", r.pressure.Load())
	}
	recorded := false
	for _, e := range records(t, path) {
		recorded = recorded || (e.Kind == KindEvicted && e.File == filepath.Base(source) && e.Reason == evictPressure && e.Target == "live")
	}
	if !recorded {
		t.Fatal("no audit.evicted record for the rotated file")
	}
}
