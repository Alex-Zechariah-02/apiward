// The archive folder's identity: what an archive that is away keeps from the
// log, and when the log adopts a folder.

package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// archivedLog is a closed log with an outcome in its archive.
func archivedLog(t *testing.T) (s Settings, path string, since time.Time) {
	t.Helper()
	s = Settings{MaxBytes: 4 << 10, MaxFiles: 64, WhenFull: FullEvict, Append: true}
	since = time.Now().UTC()
	a, path, archive := archiving(t, s)
	s.Archive = archive
	if err := a.Commit(t.Context(), Event{Kind: TransitionRejected, Transition: "x"}); err != nil {
		t.Fatal(err)
	}
	commitUntil(t, a, func() bool { return len(stored(t, path, archive, archive)) >= 2 })
	shut(t, a)
	return s, path, since
}

func shut(t *testing.T, a *AuditLog) {
	t.Helper()
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func readText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func folderNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// While another folder stands at the archive's path, over a restart too, the
// log stores nothing there, says that the archive is away and does not take an
// outcome in it for absent. The real one takes the files once it is back.
func TestAwayArchiveTakesNoFile(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]string{"empty mount point": "", "another disk": NewRequestID() + "\n"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, path, since := archivedLog(t)
			live, archive := filepath.Dir(path), s.Archive
			restore := hideArchive(t, archive, true)
			foreign := filepath.Join(archive, identityFile)
			want := 0
			if content != "" {
				want = 1
				if err := os.WriteFile(foreign, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			a := OpenAudit(path, s)
			commitUntil(t, a, func() bool { return len(stored(t, path, "", live)) >= 3 })
			// A pass that has compressed a file in the log folder has passed the archive over.
			waitFor(t, time.Now().Add(20*time.Second), "the fallback", func() bool {
				files := stored(t, path, "", live)
				return len(files) > 0 && files[0].Packed
			})
			if names := folderNames(t, archive); len(names) != want {
				t.Errorf("the folder at the archive's path holds %v, want %d names", names, want)
			}
			if state, _ := a.Archive(); state.Usable {
				t.Error("the archive counts as usable")
			}
			if err := a.Snapshot(func(found Snapshot) error {
				if found.Unlisted == nil {
					t.Error("a snapshot does not say that the archive is away")
				}
				return found.Active.Close()
			}); err != nil {
				t.Fatal(err)
			}
			traces, err := a.FindTransitions(t.Context(), map[string]TransitionMatch{"x": {Kind: TransitionRejected, Since: since}})
			if err != nil || traces["x"] != TraceUnknown {
				t.Errorf("trace of the archived outcome: %d (%v), want %d", traces["x"], err, TraceUnknown)
			}
			shut(t, a)
			if content != "" {
				if err := os.Remove(foreign); err != nil {
					t.Fatal(err)
				}
			}
			restore()
			before := len(stored(t, path, archive, archive))
			a = OpenAudit(path, s)
			waitFor(t, time.Now().Add(20*time.Second), "the move to the real archive", func() bool {
				return len(stored(t, path, "", live)) == 0
			})
			shut(t, a)
			if after := len(stored(t, path, archive, archive)); after <= before {
				t.Errorf("%d archived files once the archive is back, want more than %d", after, before)
			}
		})
	}
}

// A missing archive folder is not made again: a new one would be empty.
func TestAwayArchiveIsNotMade(t *testing.T) {
	t.Parallel()
	s, path, _ := archivedLog(t)
	if err := os.Rename(s.Archive, s.Archive+"-aside"); err != nil {
		t.Fatal(err)
	}
	a := OpenAudit(path, s)
	state, _ := a.Archive()
	shut(t, a)
	if fileExists(s.Archive) || state.Usable {
		t.Errorf("folder made %t, usable %t; want neither", fileExists(s.Archive), state.Usable)
	}
}

// Each case changes a closed log's folders; the next start adopts the folder at
// the configured path, or keeps it away.
func TestArchiveAdoption(t *testing.T) {
	t.Parallel()
	remove := func(t *testing.T, path string) {
		t.Helper()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		change func(t *testing.T, path string, s *Settings)
		usable bool
		kept   bool // the folder's ID stays
	}{
		"nothing changed": {change: func(*testing.T, string, *Settings) {}, usable: true, kept: true},
		"an archive without an identity": {usable: true, change: func(t *testing.T, path string, s *Settings) {
			remove(t, ArchiveFile(path))
			remove(t, filepath.Join(s.Archive, identityFile))
		}},
		"a crash between the two files": {usable: true, kept: true, change: func(t *testing.T, path string, _ *Settings) {
			remove(t, ArchiveFile(path))
			if err := os.WriteFile(ArchiveFile(path)+".tmp", []byte("half"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		"a changed path": {usable: true, kept: true, change: func(t *testing.T, _ string, s *Settings) {
			moved := s.Archive + "-moved"
			if err := os.Rename(s.Archive, moved); err != nil {
				t.Fatal(err)
			}
			s.Archive = moved
		}},
		"a swapped disk": {change: func(t *testing.T, _ string, s *Settings) { hideArchive(t, s.Archive, true) }},
		"a swapped disk, its file deleted": {usable: true, change: func(t *testing.T, path string, s *Settings) {
			hideArchive(t, s.Archive, true)
			remove(t, ArchiveFile(path))
		}},
		"a damaged file in the log folder": {kept: true, change: func(t *testing.T, path string, _ *Settings) {
			if err := os.WriteFile(ArchiveFile(path), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		"a damaged identity": {usable: true, change: func(t *testing.T, path string, s *Settings) {
			remove(t, ArchiveFile(path))
			if err := os.WriteFile(filepath.Join(s.Archive, identityFile), []byte("half"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, path, _ := archivedLog(t)
			first := readText(t, filepath.Join(s.Archive, identityFile))
			tc.change(t, path, &s)
			a := OpenAudit(path, s)
			state, _ := a.Archive()
			shut(t, a)
			if state.Usable != tc.usable {
				t.Fatalf("usable %t, want %t", state.Usable, tc.usable)
			}
			if !tc.usable {
				return
			}
			id := readText(t, filepath.Join(s.Archive, identityFile))
			if (id == first) != tc.kept || !validIdentity(strings.TrimSpace(id)) {
				t.Errorf("identity %q after %q, want it kept: %t", id, first, tc.kept)
			}
			if held, want := readText(t, ArchiveFile(path)), id+s.Archive+"\n"; held != want {
				t.Errorf("the log folder names %q, want %q", held, want)
			}
		})
	}
}

// Deleting the log folder's file adopts a new disk at the next start, not in a
// running log, whose archive may only be disconnected.
func TestRunningLogKeepsItsArchive(t *testing.T) {
	t.Parallel()
	s, path, _ := archivedLog(t)
	a := OpenAudit(path, s)
	t.Cleanup(func() { shut(t, a) })
	a.archive.halt(t.Context()) // probe belongs to one goroutine
	hideArchive(t, s.Archive, true)
	if err := os.Remove(ArchiveFile(path)); err != nil {
		t.Fatal(err)
	}
	if a.archive.probe() == nil || a.archive.check() == nil {
		t.Error("a running log took another folder for its archive")
	}
	if names := folderNames(t, s.Archive); len(names) != 0 {
		t.Errorf("the other folder holds %v, want nothing", names)
	}
}

// An archive that is the log folder needs no identity.
func TestLogFolderNeedsNoIdentity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	a := OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 4, Append: true, Storage: Storage{Archive: dir}})
	state, _ := a.Archive()
	shut(t, a)
	if !state.Usable || fileExists(filepath.Join(dir, identityFile)) || fileExists(ArchiveFile(path)) {
		t.Errorf("usable %t, files %v; want a usable archive and no identity", state.Usable, folderNames(t, dir))
	}
}

// A listing during which the disk goes, or comes back, never counts as whole.
func TestListingStraddlesADisconnect(t *testing.T) {
	t.Parallel()
	for name, goes := range map[string]bool{"goes": true, "comes back": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, path, _ := archivedLog(t)
			change := hideArchive(t, s.Archive, true)
			if goes {
				change()
				change = func() { hideArchive(t, s.Archive, true) }
			}
			list := func(active, archive string) (Listing, error) {
				if archive != "" && goes {
					change()
				}
				found, err := ListFiles(active, archive)
				if !goes {
					change()
				}
				return found, err
			}
			found, err := listOwn(path, s.Archive, list, func() error { return checkLinked(path, s.Archive) })
			if err != nil || found.Unlisted == nil {
				t.Errorf("unlisted %v, error %v; want the archive away", found.Unlisted, err)
			}
			if archived := func() (n int) {
				for _, f := range found.Files {
					if f.Archived {
						n++
					}
				}
				return n
			}(); archived != 0 {
				t.Errorf("%d archived files listed, want none", archived)
			}
		})
	}
}

// The start reconciliation reads no rotated file while the archive is away.
func TestAwayArchiveLeavesNoHistory(t *testing.T) {
	t.Parallel()
	s, path, _ := archivedLog(t)
	hideArchive(t, s.Archive, true)
	if err := os.WriteFile(securitylog.RotatedName(path, time.Now()), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	files, history, err := startFiles(path, s.Archive)
	if err != nil || len(files) == 0 || len(history) != 0 {
		t.Errorf("%d files, %d in the history (%v); want the live ones and none", len(files), len(history), err)
	}
}
