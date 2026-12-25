// Eviction decisions distinguish exhausted live capacity from an optional
// archive bound, and disk pressure picks one file per unseen space failure.

package audit

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestEvictionHonorsRemainingBytes(t *testing.T) {
	t.Parallel()
	files := []securitylog.File{{Name: "oldest", Dir: "live", Bytes: 1}}
	for _, scenario := range []struct {
		remaining int64
		want      int
	}{
		{-1, 0},
		{0, 0},
		{1, -1},
	} {
		if got := securitylog.OldestOver(files, false, scenario.remaining); got != scenario.want {
			t.Errorf("remaining %d: selected %d, want %d", scenario.remaining, got, scenario.want)
		}
	}
}

func TestArchiveBudgetRetainsItsDisabledMode(t *testing.T) {
	t.Parallel()
	files := []securitylog.File{{Name: "oldest", Dir: "archive", Bytes: 2, Archived: true}}
	for _, scenario := range []struct {
		budget int64
		want   securitylog.Choice
	}{
		{0, securitylog.Choice{}},
		{1, securitylog.Take(0, 0)},
		{2, securitylog.Choice{}},
	} {
		r := archiver{dir: "archive", budget: scenario.budget}
		if got := r.overArchive(files, 0, 0); got != scenario.want {
			t.Errorf("archive budget %d: selected %+v, want %+v", scenario.budget, got, scenario.want)
		}
	}
}

// underPressure evicts one file on the live disk per unseen space failure only
// while health is healthNoSpace or healthDown, including when no archive
// folder is configured (r.dir == "").
func TestUnderPressureEvictsOnSpaceFails(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	log := &AuditLog{}
	r := &archiver{live: dir, log: log, own: archiveOf(log.path, ""), ctx: t.Context()}
	files := []securitylog.File{{Name: "audit-2026-01-01T00-00-00.000.log", Dir: dir, Bytes: 1}}

	// Healthy log with no space failures never triggers space-failure eviction.
	if got := r.underPressure(files, 0); got != (securitylog.Choice{}) {
		t.Fatalf("healthy log with 0 spaceFails: picked %+v, want nothing", got)
	}
	// Healthy log even with an unseen spaceFail does not evict once writing resumed.
	log.spaceFails.Store(1)
	if got := r.underPressure(files, 0); got != (securitylog.Choice{}) {
		t.Fatalf("healthy log with stale spaceFails: picked %+v, want nothing", got)
	}
	// healthNoSpace with r.dir == "" evicts once per unseen spaceFail.
	log.health.Store(int32(healthNoSpace))
	first := r.underPressure(files, 0)
	if first != securitylog.Take(0, 1) {
		t.Fatalf("healthNoSpace with unseen spaceFail and no archive: picked %+v", first)
	}
	if got := r.underPressure(files, 1); got != (securitylog.Choice{}) {
		t.Fatalf("healthNoSpace with already-seen spaceFail: picked %+v, want nothing", got)
	}
	// healthDown with a new spaceFail (replace() hit ENOSPC) evicts once.
	log.health.Store(int32(healthDown))
	if got := r.underPressure(files, 1); got != (securitylog.Choice{}) {
		t.Fatalf("healthDown with seen spaceFail: picked %+v, want nothing", got)
	}
	log.spaceFails.Store(2)
	second := r.underPressure(files, 1)
	if second != securitylog.Take(0, 2) {
		t.Fatalf("healthDown with unseen spaceFail and no archive: picked %+v", second)
	}
	if got := r.underPressure(files, 2); got != (securitylog.Choice{}) {
		t.Fatalf("healthDown after spaceFail seen: picked %+v, want nothing", got)
	}
	// A failure's recovery between the counter reads can leave seen above fails.
	if got := r.underPressure(files, 3); got != (securitylog.Choice{}) {
		t.Fatalf("healthDown with seen above spaceFails: picked %+v, want nothing", got)
	}
}

// One refused write evicts one file in a whole pass, also while the log is
// still out of space: the pass counts the refusal as seen once the file goes.
func TestTrimAnswersRefusedWriteOnce(t *testing.T) {
	t.Parallel()
	// The bubble's clock stands still while the pass runs, so the writer does not retry in between.
	synctest.Test(t, func(t *testing.T) {
		a, path, archive := archiving(t, Settings{MaxBytes: 4 << 10, MaxFiles: 64, WhenFull: FullEvict})
		commitUntil(t, a, func() bool { return len(stored(t, path, archive, archive)) >= 3 })
		a.archive.halt(t.Context())
		a.archive.ctx = t.Context()
		files, err := RotatedFiles(path, archive)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			a.health.Store(int32(healthWriting))
			if err := a.Close(context.Background()); err != nil {
				t.Error(err)
			}
		})
		a.spaceFails.Store(1)
		a.health.Store(int32(healthNoSpace))
		a.archive.trim()
		if n := a.evictions.Load(); n != 1 || fileExists(files[0].Path()) || !fileExists(files[1].Path()) {
			t.Fatalf("one refused write evicted %d files, want the oldest alone", n)
		}
	})
}
