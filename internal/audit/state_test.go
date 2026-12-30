// The archiver's published state: a pass whose file listing fails still
// measures the disks, so the free-space gauges and alerts never freeze on an
// earlier pass.

package audit

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPassMeasuresDisksWhenListingFails(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// The log's folder is missing, so listing fails, while the disk measured
	// as the log's is a real folder: the gateway can still write a file it
	// knows in a folder it cannot list.
	r := newArchiver(&AuditLog{path: filepath.Join(dir, "missing", "audit.log"), opener: os.OpenFile}, Storage{Archive: filepath.Join(dir, "archive")})
	r.live = dir
	r.pass()
	state, _ := (&AuditLog{archive: r}).Archive()
	if state.FreeLog < 0 || state.TotalLog <= 0 || state.FreeArchive < 0 || state.TotalArchive <= 0 {
		t.Fatalf("disks after a failed listing: log %d of %d, archive %d of %d bytes free", state.FreeLog, state.TotalLog, state.FreeArchive, state.TotalArchive)
	}
}

func TestUnreadableDiskIsLogged(t *testing.T) {
	// Serial: temporarily owns the process-wide default logger.
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	dir := t.TempDir()
	r := newArchiver(&AuditLog{path: filepath.Join(dir, "audit.log")}, Storage{Archive: filepath.Join(dir, "archive")})
	r.live = "not a\x00path"
	r.measure()
	Flush(time.Minute)
	if state, _ := (&AuditLog{archive: r}).Archive(); state.FreeLog != -1 || !strings.Contains(output.String(), "reading a security log disk") {
		t.Errorf("free bytes of an unreadable disk %d, want -1 and a log line; log: %s", state.FreeLog, output.String())
	}
}
