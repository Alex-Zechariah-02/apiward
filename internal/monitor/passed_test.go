// Files a search has read past are closed before it ends.

package monitor

import (
	"path/filepath"
	"testing"
)

func TestSearchClosesPassedFiles(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active+".1", 1, 2, "")
	writeAuditFile(t, active+".2", 3, 4, "")
	writeAuditFile(t, active, 5, 6, "")
	s, err := snapshotOf(active, active+".2", active+".1")
	if err != nil {
		t.Fatal(err)
	}
	files, _, err := hold(s, nil, PageScan)
	if err != nil || len(files) != 3 {
		t.Fatal(len(files), err)
	}
	h := &held{files: files}
	first := &meddling{LogReader: files[0].file}
	second := &meddling{LogReader: files[1].file}
	third := &meddling{LogReader: files[2].file}
	files[0].file, files[1].file, files[2].file = first, second, third
	third.read = func() {
		if !first.closed || !second.closed || third.closed {
			t.Errorf("in the last file: closed %t, %t, %t; want only the files read past", first.closed, second.closed, third.closed)
		}
	}
	if _, err := search(t.Context(), h, nil, Query{}, 100, PageScan); err != nil {
		t.Fatal(err)
	}
	if err := closeFiles(h.files); err != nil {
		t.Fatal(err)
	}
}
