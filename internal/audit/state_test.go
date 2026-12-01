// The archiver's published state: a pass whose file listing fails still
// measures the disks, so the free-space gauges and alerts never freeze on an
// earlier pass.

package audit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPassMeasuresDisksWhenListingFails(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// The log's folder is missing, so listing fails, while the disk measured
	// as the log's is a real folder: the gateway can still write a file it
	// knows in a folder it cannot list.
	r := newArchiver(&AuditLog{path: filepath.Join(dir, "missing", "audit.log"), opener: os.OpenFile}, Settings{Storage: Storage{Archive: filepath.Join(dir, "archive")}})
	r.live = dir
	r.pass()
	state, _ := (&AuditLog{archive: r}).Archive()
	if state.FreeLog < 0 || state.TotalLog <= 0 || state.FreeArchive < 0 || state.TotalArchive <= 0 {
		t.Fatalf("disks after a failed listing: log %d of %d, archive %d of %d bytes free", state.FreeLog, state.TotalLog, state.FreeArchive, state.TotalArchive)
	}
}
