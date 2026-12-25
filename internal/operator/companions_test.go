// Every SQLite companion file of a database is found by the restore checks.

package operator

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCompanionsRefused(t *testing.T) {
	t.Parallel()
	// Literal names, not companions(): a suffix dropped from the naming table
	// must still fail here.
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		t.Run(suffix, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "staging.db")
			if err := os.WriteFile(path+suffix, []byte("stale"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := ensureNoCompanions(path); err == nil {
				t.Fatalf("a %s file beside %s was not refused", suffix, path)
			}
		})
	}
	t.Run("none", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "staging.db")
		if err := ensureNoCompanions(path); err != nil {
			t.Fatalf("no companion files: %v", err)
		}
	})
}

// The security log replaces its own companion files, so no other file of the
// deployment may have one of their names.
func TestLogCompanionIsNoOtherFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	config, log := filepath.Join(dir, "gateway.json"), filepath.Join(dir, "audit.log")
	if err := os.WriteFile(config, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckPaths(config, Config{Database: filepath.Join(dir, "gateway.db"), AuditLog: log}, "run", nil); err != nil {
		t.Fatalf("distinct files: %v", err)
	}
	for _, suffix := range []string{".reserve", ".reserve.tmp", ".evict.reserve", ".evict.reserve.tmp", ".archive", ".archive.tmp"} {
		if err := CheckPaths(config, Config{Database: log + suffix, AuditLog: log}, "run", nil); err == nil {
			t.Errorf("a database at the log's own %s was accepted", suffix)
		}
	}
}
