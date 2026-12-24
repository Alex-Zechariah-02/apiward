// A length read that fails once while the files are held.

package monitor

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

type flakyEnd struct {
	audit.LogReader
	failed bool
}

func (f *flakyEnd) End() (int64, error) {
	if !f.failed {
		f.failed = true
		return 0, errors.New("read error")
	}
	return f.LogReader.End()
}

func TestHoldReportsAFailedLength(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active+".1", 1, 2, "")
	writeAuditFile(t, active, 3, 4, "")
	s, err := snapshotOf(active, active+".1")
	if err != nil {
		t.Fatal(err)
	}
	s.Active = &flakyEnd{LogReader: s.Active}
	files, missing, err := hold(s, nil, PageScan)
	if err != nil {
		t.Fatal(err)
	}
	result, err := search(t.Context(), &held{files: files}, nil, Query{}, 100, PageScan)
	closeErr := closeFiles(files)
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	if err == nil && len(result.Items) != 4 {
		t.Errorf("requests %v, missing %v, next %v, no error: older file dropped silently", refsOf(result.Items), missing, result.Next)
	}
}
