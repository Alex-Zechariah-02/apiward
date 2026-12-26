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
						if err := log.Claim(); err != nil {
							t.Logf("met another log: %v", err)
						}
					})
				}
				close(start)
				group.Wait()
				// One that met another at the damaged file claims again at its next pass.
				for _, log := range logs {
					if err := log.Claim(); err != nil {
						t.Errorf("claiming again: %v", err)
					}
				}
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
			kept := []string{"other.tmp", markName + ".tmp", markName + ".notes.tmp", markName + ".0123.tmp", markName + ".4294967296.tmp"}
			for _, name := range kept {
				writeFile(t, filepath.Join(dir, name), "")
			}
			if err := archiveIn(t, dir).Claim(); err != nil {
				t.Fatal(err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 1+len(kept) {
				t.Errorf("the folder holds %v (%v), want the ID file and %s", entries, err, kept)
			}
		})
	}
}

// A leftover that cannot be deleted keeps no log from an archive whose ID it can
// read.
func TestStuckLeftoverKeepsTheArchive(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := archiveIn(t, dir).Claim(); err != nil {
		t.Fatal(err)
	}
	stuck := filepath.Join(dir, markName+".123.tmp")
	writeFile(t, stuck, "half")
	// Opened so, the file cannot be deleted on Windows; elsewhere the folder's mode refuses it.
	file, err := os.Open(stuck)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := errors.Join(file.Close(), os.Chmod(dir, 0o700)); err != nil {
			t.Error(err)
		}
	})
	if err := os.Remove(stuck); err == nil {
		t.Skip("root ignores the folder's mode bits")
	}
	log := archiveIn(t, dir)
	if err := log.Claim(); err != nil {
		t.Errorf("claiming: %v", err)
	}
	if err := log.Check(); err != nil {
		t.Errorf("checking: %v", err)
	}
}

// The open folder stays the archive that was checked, whatever its path names
// later.
func TestOpenChecksTheFolderItOpens(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	log := archiveIn(t, dir)
	if err := log.Claim(); err != nil {
		t.Fatal(err)
	}
	root, err := log.Open()
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "a.tmp"), "new")
	writeFile(t, filepath.Join(dir, "a"), "old")
	if err := errors.Join(securitylog.RenameIn(root, "a.tmp", "a"), securitylog.SyncRoot(root), root.Close()); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(dir, "a")); got != "new" {
		t.Errorf("the renamed file holds %q, want %q", got, "new")
	}
	writeFile(t, filepath.Join(dir, markName), strings.Repeat("0", 32)+"\n")
	if root, err := log.Open(); !errors.Is(err, securitylog.ErrAway) {
		t.Errorf("opened %v (%v), want %v", root, err, securitylog.ErrAway)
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
