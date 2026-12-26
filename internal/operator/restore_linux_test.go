// A live database path whose state cannot be read is not treated as absent, and
// a restore whose folder cannot be synced says that the database is live.

package operator

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A symbolic link to itself makes every stat of the live path fail with a
// loop error, not absence: replacing it would keep no copy of what it names.
func TestRestoreRefusesUnreadableLivePath(t *testing.T) {
	t.Parallel()
	live := filepath.Join(t.TempDir(), "gateway.db")
	if err := os.Symlink(live, live); err != nil {
		t.Fatal(err)
	}
	if err := checkLive(context.Background(), live, "installation"); err == nil || !errors.Is(err, errLiveInspect) {
		t.Fatalf("a live path whose state cannot be read was accepted as absent: %v", err)
	}
}

// Once the restored database is in place, a folder that cannot be synced fails
// the command, and the error still says what is live and what to do next.
func TestRestoreNamesLiveDatabaseWhenSyncFails(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root ignores the folder's mode bits")
	}
	o := testOperator(t)
	flags := restoreFixture(t, o)
	dir := filepath.Join(t.TempDir(), "live")
	// Files can be made and renamed in a folder that cannot be read, but not synced.
	if err := os.Mkdir(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Error(err)
		}
	})
	o.config.Database = filepath.Join(dir, "live.db")
	code, err := runRestore(o, flags)
	failed, ok := errors.AsType[*unrecorded](err)
	if code != 1 || !ok || !errors.Is(err, os.ErrPermission) || !strings.HasPrefix(failed.done, "restored ") {
		t.Fatalf("exit %d, %v", code, err)
	}
	if found, err := present(o.config.Database); err != nil || !found {
		t.Errorf("the restored database is not live: %t, %v", found, err)
	}
}
