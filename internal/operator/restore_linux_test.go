// A live database path whose state cannot be read is not treated as absent.

package operator

import (
	"context"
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
	if err := checkLive(context.Background(), live, "installation"); err == nil || !strings.Contains(err.Error(), "cannot be inspected") {
		t.Fatalf("a live path whose state cannot be read was accepted as absent: %v", err)
	}
}
