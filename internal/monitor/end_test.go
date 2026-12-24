// A length read that fails during a search.

package monitor

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

var errLength = errors.New("read error")

type brokenEnd struct{ audit.LogReader }

func (brokenEnd) End() (int64, error) { return 0, errLength }

// The failure ends the search: going on would drop the file's requests
// silently.
func TestHoldReportsAFailedLength(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active+".1", 1, 2, "")
	writeAuditFile(t, active, 3, 4, "")
	w := pathWalk(active, active+".1")
	list := w.snapshot
	w.snapshot = func(read func(audit.Snapshot) error) error {
		return list(func(s audit.Snapshot) error {
			s.Active = brokenEnd{s.Active}
			return read(s)
		})
	}
	if result, err := w.search(t.Context(), nil, Query{}, 100, PageScan); !errors.Is(err, errLength) {
		t.Errorf("requests %v, next %v, error %v; want %v", refsOf(result.Items), result.Next, err, errLength)
	}
}
