// The count of files that wait while the archive folder is missing.

package audit

import (
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
)

func TestMissingArchiveLeavesItsFilesWaiting(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.log")
		archive := DefaultArchive(path)
		a := OpenAudit(path, Settings{MaxBytes: 4 << 10, MaxFiles: 8, WhenFull: FullEvict, Append: true, Storage: Storage{Archive: archive}})
		synctest.Wait()
		if err := os.Rename(archive, archive+"-away"); err != nil {
			t.Fatal(err)
		}
		for waiting := 0; waiting < 2; {
			if err := a.Commit(t.Context(), Event{Kind: RequestAdmitted, RequestID: NewRequestID()}); err != nil {
				t.Fatal(err)
			}
			files, err := RotatedFiles(path, "")
			if err != nil {
				t.Fatal(err)
			}
			waiting = len(files)
		}
		synctest.Sleep(archiveCheck)
		synctest.Wait()
		if state, _ := a.Archive(); state.Usable || state.Waiting != 2 {
			t.Errorf("usable %t with %d files waiting, want 2 waiting for a missing archive", state.Usable, state.Waiting)
		}
		shut(t, a)
	})
}
