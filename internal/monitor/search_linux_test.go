// A rotated file whose first record cannot be read fails the listing, so the
// missing predecessor it may name is never silently left out.

package monitor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLogFilesRefusesUnreadableSuccessor(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root ignores the file's mode bits")
	}
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	// audit.log.3 cannot be read; it would name audit.log.2, which is gone.
	for name, previous := range map[string]string{"audit.log": "audit.log.3", "audit.log.3": "audit.log.2", "audit.log.1": "audit.log.0"} {
		head := `{"event_id":"r-` + name + `","kind":"audit.rotated","file":"` + previous + `"}` + "\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(head), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(active+".3", 0); err != nil {
		t.Fatal(err)
	}
	if files, missing, _, err := LogFiles(active, ""); err == nil {
		t.Fatalf("an unreadable rotated file was skipped: files %v, missing %v", files, missing)
	}
}
