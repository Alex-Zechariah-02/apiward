// Eviction decisions distinguish exhausted live capacity from an optional
// archive bound, and disk pressure picks one file per unseen space failure.

package audit

import (
	"testing"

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
		want   int
	}{
		{0, -1},
		{1, 0},
		{2, -1},
	} {
		r := archiver{dir: "archive", budget: scenario.budget}
		if got := r.overArchive(files, 0, 0); got.At != scenario.want {
			t.Errorf("archive budget %d: selected %d, want %d", scenario.budget, got.At, scenario.want)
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
	r := &archiver{live: dir, log: log}
	files := []securitylog.File{{Name: "audit-2026-01-01T00-00-00.000.log", Dir: dir, Bytes: 1}}

	// Healthy log with no space failures never triggers space-failure eviction.
	if at := r.underPressure(files, 0).At; at != -1 {
		t.Fatalf("healthy log with 0 spaceFails: picked %d, want -1", at)
	}
	// Healthy log even with an unseen spaceFail does not evict once writing resumed.
	log.spaceFails.Store(1)
	if at := r.underPressure(files, 0).At; at != -1 {
		t.Fatalf("healthy log with stale spaceFails: picked %d, want -1", at)
	}
	// healthNoSpace with r.dir == "" evicts once per unseen spaceFail.
	log.health.Store(int32(healthNoSpace))
	first := r.underPressure(files, 0)
	if first.At != 0 || first.Seen != 1 {
		t.Fatalf("healthNoSpace with unseen spaceFail and no archive: picked %+v", first)
	}
	if at := r.underPressure(files, first.Seen).At; at != -1 {
		t.Fatalf("healthNoSpace with already-seen spaceFail: picked %d, want -1", at)
	}
	// healthDown with a new spaceFail (replace() hit ENOSPC) evicts once.
	log.health.Store(int32(healthDown))
	if at := r.underPressure(files, first.Seen).At; at != -1 {
		t.Fatalf("healthDown with seen spaceFail: picked %d, want -1", at)
	}
	log.spaceFails.Store(2)
	second := r.underPressure(files, first.Seen)
	if second.At != 0 || second.Seen != 2 {
		t.Fatalf("healthDown with unseen spaceFail and no archive: picked %+v", second)
	}
	if at := r.underPressure(files, second.Seen).At; at != -1 {
		t.Fatalf("healthDown after spaceFail seen: picked %d, want -1", at)
	}
}
