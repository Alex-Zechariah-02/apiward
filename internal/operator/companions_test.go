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
