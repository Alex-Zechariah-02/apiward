// Evictions while the archive folder is away, in both forms: a folder that
// cannot be listed and an unmounted archive's empty mount point.

package audit

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// hideArchive puts the archive folder away and returns what brings it back.
func hideArchive(t *testing.T, archive string, listable bool) (restore func()) {
	t.Helper()
	aside := archive + "-aside"
	untilFree(t, func() error { return os.Rename(archive, aside) })
	var err error
	if listable {
		err = os.Mkdir(archive, 0o700)
	} else {
		err = os.WriteFile(archive, nil, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		untilFree(t, func() error { return os.Remove(archive) })
		untilFree(t, func() error { return os.Rename(aside, archive) })
	}
}

// untilFree repeats act until it succeeds: Windows refuses to move or delete a
// folder while the archiver has it open.
func untilFree(t *testing.T, act func() error) {
	t.Helper()
	var last error
	defer func() {
		if last != nil {
			t.Logf("last answer: %v", last)
		}
	}()
	waitFor(t, time.Now().Add(20*time.Second), "the archive folder to be free", func() bool {
		last = act()
		return last == nil
	})
}

// named is the file that the first record of f names as the one before it.
func named(t *testing.T, f securitylog.File) string {
	t.Helper()
	head := allRecords(t, f.Path())[0]
	if head.Kind != KindRotated && (head.Kind != KindRecovered || head.File == "") {
		t.Fatalf("%s starts with %s, want %s, or %s with a file", f.Name, head.Kind, KindRotated, KindRecovered)
	}
	return head.File
}

// Files evicted while the archive is away are evicted, not missing, once its
// older files are back. One tombstone answers for the whole run of them,
// since only the first file left names an evicted one.
func TestEvictionWhileArchiveIsAway(t *testing.T) {
	t.Parallel()
	for name, listable := range map[string]bool{"unlisted": false, "empty mount point": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, path, archive := archiving(t, Settings{MaxBytes: 4 << 10, MaxFiles: 3, WhenFull: FullEvict})
			t.Cleanup(func() {
				if err := a.Close(context.Background()); err != nil {
					t.Error(err)
				}
			})
			commitUntil(t, a, func() bool { return len(stored(t, path, archive, archive)) >= 2 })
			a.archive.halt(t.Context()) // trim belongs to one goroutine
			a.archive.ctx = t.Context()
			// The archiver may have evicted under pressure before it stopped.
			earlier, err := Tombstones(path)
			if err != nil {
				t.Fatal(err)
			}
			restore := hideArchive(t, archive, listable)
			live := filepath.Dir(path)
			for range 2 {
				commitUntil(t, a, func() bool { return len(stored(t, path, archive, live)) >= 6 })
				before := a.evictions.Load()
				a.archive.trim()
				if n := a.evictions.Load() - before; n < 2 {
					t.Fatalf("the pass evicted %d files, want at least 2", n)
				}
			}
			a.archive.trim() // a pass that evicts nothing keeps the tombstone too
			evicted := named(t, stored(t, path, archive, live)[0])
			names, err := Tombstones(path)
			kept := names[evicted]
			maps.DeleteFunc(names, func(name string, _ bool) bool { return earlier[name] })
			if err != nil || !kept || len(names) != 1 {
				t.Errorf("tombstones added while the archive is away: %v (%v), want %s alone", names, err, evicted)
			}
			restore()
			a.archive.trim()
			if names, err := Tombstones(path); err != nil || !names[evicted] {
				t.Errorf("tombstones after the archive is back: %v (%v), want %s", names, err, evicted)
			}
		})
	}
}

// Only an archive folder of its own can hide files.
func TestHiddenNeedsAnArchive(t *testing.T) {
	t.Parallel()
	live, archive := t.TempDir(), t.TempDir()
	file := securitylog.File{Name: "audit.log.1", Dir: live}
	archived := securitylog.File{Name: "audit.log.1", Dir: archive, Archived: true}
	for name, tc := range map[string]struct {
		dir   string
		files []securitylog.File
		want  bool
	}{
		"no archive":        {files: []securitylog.File{file}},
		"the log folder":    {dir: live, files: []securitylog.File{file}},
		"empty archive":     {dir: archive, files: []securitylog.File{file}, want: true},
		"archive with file": {dir: archive, files: []securitylog.File{archived}},
	} {
		if got := (&archiver{live: live, dir: tc.dir}).hidden(tc.files); got != tc.want {
			t.Errorf("%s: hidden %t, want %t", name, got, tc.want)
		}
	}
}
