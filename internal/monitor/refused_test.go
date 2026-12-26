// A file that cannot be opened when the scan reaches it.

package monitor

import (
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// Windows refuses to open a file that is being deleted. A refusal that ends is
// not an error, and one that stays is.
func TestRefusedFileIsOpenedAgain(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		refusals int
		want     []string
	}{"once": {1, []string{"4", "3", "2", "1"}}, "always": {refusals: 2}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			active := filepath.Join(t.TempDir(), "audit.log")
			writeAuditFile(t, active+".1", 1, 2, "")
			writeAuditFile(t, active, 3, 4, "")
			w := folderWalk(active, "")
			open, left := w.open, tc.refusals
			w.open = func(f securitylog.File) (audit.LogReader, error) {
				if left--; left >= 0 {
					return nil, &fs.PathError{Op: "open", Path: f.Path(), Err: fs.ErrPermission}
				}
				return open(f)
			}
			result, err := w.search(t.Context(), nil, Query{}, 100, PageScan)
			if refused := errors.Is(err, fs.ErrPermission); refused != (tc.want == nil) {
				t.Fatalf("error %v", err)
			}
			if tc.want != nil && (!slices.Equal(refsOf(result.Items), tc.want) || len(result.Missing) != 0) {
				t.Errorf("requests %v, missing %v; want %v", refsOf(result.Items), result.Missing, tc.want)
			}
		})
	}
}
