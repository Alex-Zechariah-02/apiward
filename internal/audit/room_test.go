// The shared folder cases (securitylogtest) against makeRoom: each case's
// files fill a log folder, and a log in refuse mode has room for one more
// file exactly when the case says so.

package audit

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
	"github.com/Alex-Zechariah-02/apiward/securitylog/securitylogtest"
)

func TestSharedFolders(t *testing.T) {
	t.Parallel()
	for _, tc := range securitylogtest.Folders() {
		t.Run(tc.Name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "audit.log")
			at := time.Date(2026, 12, 20, 9, 15, 4, 0, time.UTC)
			for _, size := range tc.Sizes {
				name := securitylog.RotatedName(path, at)
				if err := os.WriteFile(name, make([]byte, size), 0o600); err != nil {
					t.Fatal(err)
				}
				at = at.Add(time.Millisecond)
			}
			a := &AuditLog{path: path, maxBytes: tc.Limit, maxFiles: tc.Files}
			if got := a.makeRoom() == nil; got != tc.Room {
				t.Errorf("makeRoom() room = %v, want %v", got, tc.Room)
			}
		})
	}
}
