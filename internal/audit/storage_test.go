// Rotation and eviction tests for live storage accounting.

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

func TestRotationPublishesOnlyOneCopyOfTheRotatedBytes(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	content := []byte("{\"kind\":\"request.admitted\"}\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	log := newLog(path, Settings{MaxBytes: int64(len(content)), MaxFiles: 1, Append: true})
	if _, err := log.open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if log.file != nil {
			if err := log.file.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	if err := log.rotate(); err != nil {
		t.Fatal(err)
	}
	active, _, _, _ := log.Usage()
	used, bound := log.Budget()
	if active != 0 || used != int64(len(content)) || used != bound {
		t.Fatalf("after rotation: active=%d used=%d bound=%d, want active=0 and used=bound=%d", active, used, bound, len(content))
	}
}

// Refused writes before a deletion ends share that one deletion; a refusal
// after the deletion selects one more file so a still-full disk frees itself.
func TestQueuedSpaceFailuresShareOneDeletion(t *testing.T) {
	t.Parallel()
	// The bubble's clock stands still while the test works, so the log does not recover meanwhile.
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		a := OpenAudit(filepath.Join(dir, "audit.log"), Settings{MaxBytes: 1 << 20, MaxFiles: 8, WhenFull: FullEvict, Append: true})
		t.Cleanup(func() {
			if err := a.Close(context.Background()); err != nil {
				t.Error(err)
			}
		})
		a.archive.halt(t.Context())
		f1 := securitylog.RotatedName(a.path, time.Unix(100, 0))
		f2 := securitylog.RotatedName(a.path, time.Unix(200, 0))
		for _, p := range []string{f1, f2} {
			if err := os.WriteFile(p, []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		a.health.Store(int32(healthNoSpace))
		a.spaceFails.Store(3)
		r := &archiver{live: dir, log: a, own: archiveOf(a.path, ""), ctx: t.Context()}
		files := []securitylog.File{
			{Dir: dir, Name: filepath.Base(f1), Bytes: 3},
			{Dir: dir, Name: filepath.Base(f2), Bytes: 3},
		}
		picked := r.underPressure(files, r.spaceSeen)
		if picked != securitylog.Take(0, 1) {
			t.Fatalf("first pick = %+v, want index 0 seen 1", picked)
		}
		if err := r.evict(securitylog.Eviction{File: files[0], Reason: evictPressure, Seen: 1}); err != nil {
			t.Fatalf("first eviction: %v", err)
		}
		if r.spaceSeen != 3 {
			t.Fatalf("spaceSeen after first eviction = %d, want 3 (all 3 prior refusals answered)", r.spaceSeen)
		}
		if next := r.underPressure(files[1:], r.spaceSeen); next != (securitylog.Choice{}) {
			t.Fatalf("second pick before any new refusal = %+v, want none", next)
		}
		// A refusal after the deletion ended still selects one more file.
		a.spaceFails.Store(4)
		picked = r.underPressure(files[1:], r.spaceSeen)
		if picked != securitylog.Take(0, 4) {
			t.Fatalf("pick after new refusal = %+v, want index 0 seen 4", picked)
		}
		if err := r.evict(securitylog.Eviction{File: files[1], Reason: evictPressure, Seen: 4}); err != nil {
			t.Fatalf("second eviction: %v", err)
		}
		if r.spaceSeen != 4 {
			t.Fatalf("spaceSeen after second eviction = %d, want 4", r.spaceSeen)
		}
		a.health.Store(int32(healthWriting))
	})
}
