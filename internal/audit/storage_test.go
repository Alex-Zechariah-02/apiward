// Rotation and eviction tests for live storage accounting.

package audit

import (
	"os"
	"path/filepath"
	"testing"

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

func TestQueuedSpaceFailuresEachSelectOneFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	log := &AuditLog{}
	log.health.Store(int32(healthNoSpace))
	log.spaceFails.Store(3)
	r := &archiver{live: dir, log: log, own: archiveOf(log.path, ""), ctx: t.Context()}
	files := []securitylog.File{{Dir: dir, Name: "oldest"}, {Dir: dir, Name: "older"}, {Dir: dir, Name: "newer"}, {Dir: dir, Name: "newest"}}
	for i := range 3 {
		seen := uint64(i)
		picked := r.underPressure(files, seen)
		if picked != securitylog.Take(0, seen+1) {
			t.Fatalf("after %d evictions: picked %+v, want %+v", i, picked, securitylog.Take(0, seen+1))
		}
		files = files[1:]
	}
	if picked := r.underPressure(files, 3); picked != (securitylog.Choice{}) {
		t.Fatalf("after three evictions for three failures, picked %+v again", picked)
	}
}
