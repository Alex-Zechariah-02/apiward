// Operator file checks: a restore refuses a live database path with leftover
// companion files, an unresolvable path reports an error instead of an alias,
// a canceled check reports its context, and removal attempts every path.

package operator

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// A rollback journal left beside the live path would be rolled back into
// the promoted database on its first open, so the restore is refused.
func TestRestoreRefusesJournal(t *testing.T) {
	live := filepath.Join(t.TempDir(), "gateway.db")
	if err := os.WriteFile(live+"-journal", []byte("journal"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkLive(context.Background(), live, "installation"); err == nil {
		t.Fatal("a leftover rollback journal was accepted")
	}
}

// A path whose absolute form cannot be resolved is reported as an error,
// never compared as the empty path.
func TestPathsAliasReportsFailure(t *testing.T) {
	bad := "a\x00.db" // FullPath rejects the NUL where paths go through UTF-16.
	if runtime.GOOS != "windows" {
		// Elsewhere a relative name fails once the working directory is gone.
		dir := t.TempDir()
		t.Chdir(dir)
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
	}
	if alias, err := pathsAlias(bad, "two.db"); err == nil {
		t.Fatalf("an unresolvable path compared as alias %v", alias)
	}
}

// A canceled check reports the context instead of running the query.
func TestCheckDatabaseFileCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := checkDatabaseFile(ctx, filepath.Join(t.TempDir(), "database.db"), true); !errors.Is(err, context.Canceled) {
		t.Fatalf("a canceled check: %v", err)
	}
}

// A path that cannot be removed does not stop the removal of the ones after
// it, and every failure is reported.
func TestRemoveFilesAttemptsAll(t *testing.T) {
	dir := t.TempDir()
	blocked := filepath.Join(dir, "blocked")
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blocked, "kept.db"), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(dir, "gone.db")
	if err := os.WriteFile(gone, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeFiles(blocked, gone); err == nil {
		t.Fatal("a failed removal was not reported")
	}
	if _, err := os.Lstat(gone); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a path after a failed removal was not attempted: %v", err)
	}
}

func TestRemoveStagedDatabaseRefusesCompletedBackup(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	completed := filepath.Join(dir, "daily.db.partial")
	if err := os.WriteFile(completed, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath(completed), []byte(`{"sha256":"abc"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeStagedDatabase(context.Background(), completed, "inst-1"); err == nil {
		t.Fatal("removeStagedDatabase deleted a completed backup with a manifest")
	}
	if _, err := os.Lstat(completed); err != nil {
		t.Fatalf("completed backup missing after refusal: %v", err)
	}
}
