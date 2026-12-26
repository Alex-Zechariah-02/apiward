// A rotation and its archive copy between the two folder scans of one listing.

package audit

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestSnapshotListingStraddlesArchive(t *testing.T) {
	t.Parallel()
	a, path, archive := archiving(t, Settings{MaxBytes: 4 << 10, MaxFiles: 64, Append: true})
	closeLog(t, a)
	a.archive.halt(t.Context())
	a.archive.ctx = t.Context()
	live := filepath.Dir(path)
	moved := make(chan error, 1)
	first := true
	list := func(active string, dir folder) (Listing, error) {
		if !first {
			return listWhole(active, dir)
		}
		first = false
		before, err := securitylog.Scan(live, active)
		if err != nil {
			return Listing{}, err
		}
		if err := commitRotation(t.Context(), a); err != nil {
			return Listing{}, err
		}
		rotated := stored(t, path, "", live)[0]
		go func() { moved <- a.archive.archive(rotated) }()
		copied := filepath.Join(archive, filepath.Base(rotated.Path())+securitylog.PackedSuffix)
		waitFor(t, time.Now().Add(5*time.Second), "the archive copy", func() bool { return fileExists(copied) })
		after, err := securitylog.Scan(archive, active)
		for i := range after {
			after[i].Archived = true
		}
		return Listing{Files: append(before, after...)}, err
	}
	a.lister = func(_ context.Context, active string, dir folder) (Listing, error) { return list(active, dir) }
	err := a.Snapshot(t.Context(), func(s Snapshot) error {
		if len(s.Files) != 0 {
			t.Errorf("snapshot lists %v, the archived copy of its own active file", s.Files)
		}
		return s.Active.Close()
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-moved; err != nil {
		t.Fatal(err)
	}
}
