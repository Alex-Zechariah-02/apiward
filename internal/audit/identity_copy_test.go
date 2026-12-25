// The two identity checks around a copy into the archive folder: its ID can change
// after the last probe or during the copy, and the original then stays.
// identity_swap_test.go puts another folder at the path.

package audit

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestCopyNeedsTheOwnArchive(t *testing.T) {
	t.Parallel()
	for name, during := range map[string]bool{"gone before the copy": false, "gone during the copy": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, path, archive := archiving(t, Settings{MaxBytes: 1 << 20, MaxFiles: 8, WhenFull: FullEvict, Append: true})
			closeLog(t, a)
			if commitN(a, 1) != 1 {
				t.Fatal("a commit was refused")
			}
			a.archive.halt(t.Context())
			at := time.Now().UTC()
			seedEvents(t, securitylog.RotatedName(path, at), Event{Kind: RequestForwarded, RequestID: "a", Time: at})
			rotated := stored(t, path, archive, filepath.Dir(path))[0]
			swapped := false
			// Another disk at the path is a folder with another ID.
			swap := func() {
				swapped = true
				if err := os.WriteFile(filepath.Join(archive, identityFile), []byte(NewRequestID()+"\n"), 0o600); err != nil {
					t.Error(err)
				}
			}
			a.archive.ctx = t.Context()
			copies := 0
			if during {
				a.archive.ctx = &steppedContext{Context: t.Context(), left: 1, step: swap}
				copies = 1
			} else {
				swap()
			}
			if err := a.archive.archive(rotated); !errors.Is(err, securitylog.ErrAway) {
				t.Errorf("archiving: %v, want %v", err, securitylog.ErrAway)
			}
			if !swapped {
				t.Fatal("the copy ended before the disk could go")
			}
			if !fileExists(rotated.Path()) {
				t.Error("the original is gone")
			}
			if names := folderNames(t, archive); len(names) != 1+copies {
				t.Errorf("the other disk holds %v, want its ID file and %d copies", names, copies)
			}
			for _, e := range records(t, path) {
				if e.Kind == KindArchived {
					t.Error("the copy was recorded as archived")
				}
			}
		})
	}
}
