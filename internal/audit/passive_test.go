// A passive log reads the archive folder's rotated files but moves none:
// operator commands open it while the gateway is stopped.

package audit

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestPassiveLogMovesNoFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	rotated := securitylog.RotatedName(path, time.Now().UTC().Add(-time.Second))
	seedEvents(t, rotated, Event{Kind: RequestForwarded, Time: time.Now().UTC()})
	archive := filepath.Join(dir, "archive")

	restartAudit(t, path, Settings{Passive: true, Storage: Storage{Archive: archive}})

	if _, err := os.Stat(rotated); err != nil {
		t.Fatalf("rotated file moved or removed: %v", err)
	}
	if _, err := os.Stat(archive); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("archive folder created or unreadable: %v", err)
	}
	if fileExists(ArchiveFile(path)) {
		t.Error("a passive log named its archive")
	}
}
