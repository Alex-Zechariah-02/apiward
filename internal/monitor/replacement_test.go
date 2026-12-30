// A search of a log whose newest file replaced one that failed.

package monitor

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

func TestSearchNamesTheMissingReplacedFile(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		file, reason string
		missing      []string
	}{
		"failed sync":     {"audit.log.2", "sync_failed", []string{"audit.log.2"}},
		"failed rotation": {"audit.log.2", "rotation_failed", []string{"audit.log.2"}},
		"file at hand":    {"audit.log.1", "sync_failed", nil},
		"active file":     {"audit.log", "sync_failed", nil},
		"cut line":        {"audit.log.2", "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			active := filepath.Join(t.TempDir(), "audit.log")
			writeAuditFile(t, active+".1", 1, 2, "")
			writeAuditFile(t, active, 5, 6, "")
			content, err := os.ReadFile(active)
			if err != nil {
				t.Fatal(err)
			}
			head := `{"event_id":"r-1","kind":"` + audit.KindRecovered + `","reason":"` + tc.reason + `","file":"` + tc.file + `"}` + "\n"
			if err := os.WriteFile(active, append([]byte(head), content...), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, missing, err := listLog(active, ""); err != nil || !slices.Equal(missing, tc.missing) {
				t.Errorf("missing %v (%v), want %v", missing, err, tc.missing)
			}
		})
	}
}
