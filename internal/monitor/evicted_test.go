// An evicted predecessor in a listing: a tombstone says that older files stay,
// so an archive folder that cannot be listed leaves them unread.

package monitor

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestLogFilesNamesAnEvictedFileOfAnUnlistedArchive(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	writeAuditFile(t, active, 1, 2, "")
	prependMarker(t, active, "audit.log.2")
	archive := filepath.Join(dir, "archive")
	for path, content := range map[string]string{active + ".2.evicted": "", archive: "a file, not a folder\n"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, missing, err := LogFiles(active, archive); err != nil || !slices.Equal(missing, []string{"audit.log.2"}) {
		t.Errorf("unlisted archive: missing %v, error %v", missing, err)
	}
	if _, missing, err := LogFiles(active, ""); err != nil || len(missing) != 0 {
		t.Errorf("no archive: missing %v, error %v", missing, err)
	}
}
