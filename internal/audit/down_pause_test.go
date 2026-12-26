// A log that cannot write, with an archive over its bound: each eviction needs a
// record, and a record that fails must not start the next eviction at once.

package audit

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestDownLogTriesAnEvictionOncePerPass(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	s := Settings{MaxBytes: 4 << 10, MaxFiles: 8, WhenFull: FullEvict, Append: true, Storage: Storage{Archive: DefaultArchive(path)}}
	away := s.Archive + "-away"
	synctest.Test(t, func(t *testing.T) { rotateOnce(t, path, s.Archive) })
	if err := os.Rename(s.Archive, away); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		s.ArchiveBytes = 1
		var mu sync.Mutex
		var last *os.File
		broken, opens, at := false, 0, time.Time{}
		a := openWith(path, s, func(name string, flag int, perm os.FileMode) (*os.File, error) {
			mu.Lock()
			defer mu.Unlock()
			file, err := os.OpenFile(name, flag, perm)
			if err != nil || !broken {
				last = file
				return file, err
			}
			if now := time.Now(); now.Equal(at) {
				opens++
			} else {
				opens, at = 1, now
			}
			if opens > 10 {
				if opens == 11 {
					t.Error("the log opens a new file over and over without a pause")
				}
				synctest.Sleep(time.Second) // ends the loop
			}
			if err := file.Close(); err != nil {
				t.Error(err)
			}
			return os.Open(name) // takes no write
		})
		synctest.Wait()
		mu.Lock()
		broken = true
		if err := last.Close(); err != nil {
			t.Error(err)
		}
		mu.Unlock()
		if err := os.Rename(away, s.Archive); err != nil {
			t.Fatal(err)
		}
		synctest.Sleep(archiveCheck + 5*time.Second)
		if !a.Failed() {
			t.Error("the log takes records although its file takes no write")
		}
		if err := a.Close(t.Context()); err == nil {
			t.Error("the log closed as if it had written its last record")
		}
	})
}
