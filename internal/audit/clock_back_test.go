// A clock set back while the gateway was stopped: the names of new files follow
// those of the files before them.

package audit

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestNamesRiseAfterAClockSetBack(t *testing.T) {
	t.Parallel()
	for name, away := range map[string]bool{"files at hand": false, "archive away": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "audit.log")
			archive := DefaultArchive(path)
			var newest string
			synctest.Test(t, func(t *testing.T) {
				synctest.Sleep(time.Hour)
				newest = rotateOnce(t, path, archive)
			})
			if away {
				if err := os.Rename(archive, archive+"-away"); err != nil {
					t.Fatal(err)
				}
			}
			synctest.Test(t, func(t *testing.T) {
				if next := rotateOnce(t, path, archive); next <= newest {
					t.Errorf("the file %s was rotated after %s, want a later name", next, newest)
				}
			})
		})
	}
}

// rotateOnce runs the log until it has rotated one file more, and gives the newest
// one's name.
func rotateOnce(t *testing.T, path, archive string) string {
	t.Helper()
	a := OpenAudit(path, Settings{MaxBytes: 4 << 10, MaxFiles: 100, WhenFull: FullEvict, Append: true, Storage: Storage{Archive: archive}})
	names := func() []string {
		synctest.Wait()
		files, err := RotatedFiles(path, archive)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, f := range files {
			names = append(names, f.Plain())
		}
		return names
	}
	before := names()
	for {
		if err := a.Commit(t.Context(), Event{Kind: RequestAdmitted, RequestID: NewRequestID()}); err != nil {
			t.Fatal(err)
		}
		for _, name := range names() {
			if slices.Contains(before, name) {
				continue
			}
			if _, ok := securitylog.Parse(name, path); !ok {
				t.Fatalf("%s is no rotated file", name)
			}
			shut(t, a)
			return name
		}
	}
}
