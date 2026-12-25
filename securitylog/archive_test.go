// The identity of an archive folder: several processes that adopt it at once, a
// damaged ID file and what a crash leaves.

package securitylog_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

const (
	markName = ".test-archive"
	// adopters is how many logs adopt one folder at once.
	adopters = 4
	// attempts is how often each claims: one that met another at the damaged
	// file claims again, as a log does at its next probe.
	attempts = 200
)

// archiveIn is the archive folder dir of a new log in a folder of its own.
func archiveIn(t *testing.T, dir string) *securitylog.Archive {
	t.Helper()
	return &securitylog.Archive{Dir: dir, Link: filepath.Join(t.TempDir(), "test.archive"), Mark: markName}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// claimUntil claims until it succeeds.
func claimUntil(a *securitylog.Archive) (err error) {
	for range attempts {
		if err = a.Claim(); err == nil {
			return nil
		}
	}
	return err
}

func TestAdoptersShareOneIdentity(t *testing.T) {
	t.Parallel()
	for name, held := range map[string]string{"no ID file": "", "damaged ID file": "half", "oversized ID file": strings.Repeat("a", 1<<10)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for range 60 {
				dir := t.TempDir()
				if held != "" {
					writeFile(t, filepath.Join(dir, markName), held)
				}
				var logs [adopters]*securitylog.Archive
				for i := range logs {
					logs[i] = archiveIn(t, dir)
				}
				var group sync.WaitGroup
				start := make(chan struct{})
				for _, log := range logs {
					group.Go(func() {
						<-start
						if err := claimUntil(log); err != nil {
							t.Errorf("claiming: %v", err)
						}
					})
				}
				close(start)
				group.Wait()
				id := readFile(t, filepath.Join(dir, markName))
				for _, log := range logs {
					if err := log.Check(); err != nil {
						t.Errorf("after the others adopted it too: %v", err)
					}
					if note, want := readFile(t, log.Link), id+dir+"\n"; note != want {
						t.Errorf("noted %q, want %q", note, want)
					}
				}
				if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
					t.Errorf("the folder holds %v (%v), want the ID file alone", entries, err)
				}
				if t.Failed() {
					return
				}
			}
		})
	}
}

// A crash before the ID is in place leaves a temporary file, and one after it
// leaves both.
func TestClaimDeletesLeftovers(t *testing.T) {
	t.Parallel()
	for name, placed := range map[string]bool{"before the ID": false, "after the ID": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if placed {
				if err := archiveIn(t, dir).Claim(); err != nil {
					t.Fatal(err)
				}
			}
			writeFile(t, filepath.Join(dir, markName+".123.tmp"), "half")
			kept := filepath.Join(dir, "other.tmp")
			writeFile(t, kept, "")
			if err := archiveIn(t, dir).Claim(); err != nil {
				t.Fatal(err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 2 {
				t.Errorf("the folder holds %v (%v), want the ID file and %s", entries, err, kept)
			}
		})
	}
}

// An ID file that is damaged under a log that already uses the folder is not
// replaced: another log may use the ID it held.
func TestDamagedIdentityOfAnAdoptedFolderIsAway(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	log := archiveIn(t, dir)
	if err := log.Claim(); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, markName), "half")
	if err := log.Claim(); !errors.Is(err, securitylog.ErrAway) {
		t.Errorf("claiming: %v, want %v", err, securitylog.ErrAway)
	}
	if got := readFile(t, filepath.Join(dir, markName)); got != "half" {
		t.Errorf("the ID file holds %q, want it untouched", got)
	}
}
