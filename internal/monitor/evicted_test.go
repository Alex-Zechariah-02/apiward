// An archive folder that cannot be listed leaves its files unread: a listing
// names an evicted predecessor, and a search reports the folder.

package monitor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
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
	if _, missing, err := listLog(active, archive); err != nil || !slices.Equal(missing, []string{"audit.log.2"}) {
		t.Errorf("unlisted archive: missing %v, error %v", missing, err)
	}
	if _, missing, err := listLog(active, ""); err != nil || len(missing) != 0 {
		t.Errorf("no archive: missing %v, error %v", missing, err)
	}
}

// A search of a log whose archive folder cannot be listed says so, and one
// after the folder is back does not.
func TestSearchLogReportsTheArchive(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	archive := filepath.Join(dir, "archive")
	if err := os.WriteFile(archive, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	log := audit.OpenAudit(filepath.Join(dir, "audit.log"), audit.Settings{MaxBytes: 1 << 20, MaxFiles: 4, Append: true, Storage: audit.Storage{Archive: archive}})
	t.Cleanup(func() {
		if err := log.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	check := func(away bool) {
		t.Helper()
		result, err := SearchLog(t.Context(), log, nil, Query{}, 100, PageScan)
		if err != nil || result.Unlisted != away {
			t.Errorf("unlisted %t, error %v; want %t", result.Unlisted, err, away)
		}
	}
	check(true)
	if err := errors.Join(os.Remove(archive), os.MkdirAll(archive, 0o700)); err != nil {
		t.Fatal(err)
	}
	check(false)
}

// A damaged file between two others fails the listing: skipping it would hide
// its requests.
func TestLogFilesReportsADamagedMiddleFile(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active+".1", 1, 2, "")
	writeAuditFile(t, active, 5, 6, "")
	if err := os.WriteFile(active+".2.gz", []byte("not gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	if paths, _, err := listLog(active, ""); err == nil {
		t.Errorf("listed %v, want the damaged file's error", paths)
	}
}
