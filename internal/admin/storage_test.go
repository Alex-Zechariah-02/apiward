// Alert A3's storage conditions at their limits.

package admin

import (
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

func TestStorageAlertsAtTheirLimits(t *testing.T) {
	t.Parallel()
	healthy := audit.ArchiveState{Usable: true, FreeLog: 50, TotalLog: 100, FreeArchive: 50, TotalArchive: 100, MinFree: 0.1, ReserveSize: 5}
	for name, tc := range map[string]struct {
		change func(*audit.ArchiveState)
		want   []string
	}{
		"healthy":             {func(*audit.ArchiveState) {}, nil},
		"two files wait":      {func(s *audit.ArchiveState) { s.Waiting = 2 }, nil},
		"three files wait":    {func(s *audit.ArchiveState) { s.Waiting = 3 }, []string{"medium"}},
		"folder unusable":     {func(s *audit.ArchiveState) { s.Usable = false }, []string{"critical"}},
		"disk at threshold":   {func(s *audit.ArchiveState) { s.FreeLog = 10 }, nil},
		"disk below it":       {func(s *audit.ArchiveState) { s.FreeLog = 9 }, []string{"medium"}},
		"disk at the reserve": {func(s *audit.ArchiveState) { s.FreeArchive = 5 }, []string{"medium"}},
		"disk below reserve":  {func(s *audit.ArchiveState) { s.FreeArchive = 4 }, []string{"critical"}},
		"disk not measured":   {func(s *audit.ArchiveState) { s.FreeLog = -1 }, nil},
	} {
		state := healthy
		tc.change(&state)
		var got []string
		for _, item := range storageAlerts(state, true) {
			got = append(got, item.Severity)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: alerts %v, want %v", name, got, tc.want)
		}
	}
	if items := storageAlerts(audit.ArchiveState{Waiting: 9}, false); items != nil {
		t.Errorf("without an archiver: %v, want none", items)
	}
}
