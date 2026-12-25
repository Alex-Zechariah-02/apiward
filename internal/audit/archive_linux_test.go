// Linux archive folder tests: a folder the gateway can write to but not
// list, a folder it cannot search or resolve, which does not stop rotation,
// and a folder whose sync fails after an eviction.

//go:build linux

package audit

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// An archive folder that takes writes but cannot be listed would hide the
// files moved there from the archive budget and from eviction: it is marked
// unavailable, and rotated files stay compressed in the log folder.
func TestUnlistableArchiveIsUnavailable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the folder's mode bits")
	}
	dir := t.TempDir()
	path, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
	// Write and search without read: files can be created but not listed.
	if err := os.Mkdir(archive, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(archive, 0o700) })
	a := OpenAudit(path, Settings{MaxBytes: 4 << 10, MaxFiles: 8, WhenFull: FullEvict, Storage: Storage{Archive: archive}})
	t.Cleanup(func() { a.Close(context.Background()) })
	commitUntil(t, a, func() bool {
		for _, f := range stored(t, path, archive, dir) {
			if f.Packed {
				return true
			}
		}
		return false
	})
	if state, _ := a.Archive(); state.Usable {
		t.Fatal("an archive folder that cannot be listed is reported usable")
	}
}

// An archive folder that cannot be searched holds none of the log's names
// as far as rotation can tell: the log keeps rotating into its own folder.
func TestRotationSkipsUnsearchableArchive(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root ignores the folder's mode bits")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	archive := filepath.Join(dir, "archive")
	if err := os.Mkdir(archive, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(archive, 0o700); err != nil {
			t.Error(err)
		}
	})
	a := OpenAudit(path, Settings{MaxBytes: 4 << 10, MaxFiles: 8, WhenFull: FullEvict, Storage: Storage{Archive: archive}})
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	commitUntil(t, a, func() bool { return len(stored(t, path, archive, dir)) >= 2 })
}

// An archive folder under a link loop resolves no names: rotation treats
// it as unsearchable and keeps naming files in the log folder.
func TestRotationSkipsLoopedArchive(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	loop := filepath.Join(dir, "loop")
	back := filepath.Join(dir, "back")
	if err := os.Symlink(back, loop); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loop, back); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(loop, "archive")
	a := OpenAudit(path, Settings{MaxBytes: 4 << 10, MaxFiles: 8, WhenFull: FullEvict, Storage: Storage{Archive: archive}})
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	commitUntil(t, a, func() bool { return len(stored(t, path, archive, dir)) >= 2 })
}

// A name taken in an archive folder that is away is used again: once the
// folder is back, both files stay, listed, each with its own records.
func TestArchiveReturnsWithReusedName(t *testing.T) {
	t.Parallel()
	path, archive, real := filepath.Join(t.TempDir(), "audit.log"), filepath.Join(t.TempDir(), "archive"), t.TempDir()
	at := time.Now().Add(time.Hour)
	name := filepath.Base(securitylog.RotatedName(path, at))
	source := filepath.Join(t.TempDir(), name)
	seedEvents(t, source, Event{Kind: RequestAdmitted, RequestID: "archived", Time: at})
	if _, err := pack(t.Context(), source, real, unboundedArchive); err != nil {
		t.Fatal(err)
	}
	kept, err := os.ReadFile(filepath.Join(real, name+securitylog.PackedSuffix))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(archive, archive); err != nil {
		t.Fatal(err)
	}
	a := recoveryLog(t)
	a.path = path
	a.archive = newArchiver(a, Storage{Archive: archive})
	t.Cleanup(a.archive.cancel)
	got, err := a.freeName(at)
	if err != nil || filepath.Base(got) != name {
		t.Fatalf("name with the archive away: %q (%v), want %q", got, err, name)
	}
	seedEvents(t, got, Event{Kind: RequestAdmitted, RequestID: "live", Time: at})
	if err := errors.Join(os.Remove(archive), os.Symlink(real, archive)); err != nil {
		t.Fatal(err)
	}
	log := OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 8, WhenFull: FullEvict, Append: true})
	t.Cleanup(func() {
		if err := log.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	r := newArchiver(log, Storage{Archive: archive})
	t.Cleanup(r.cancel)
	r.pass()
	after, err := os.ReadFile(filepath.Join(real, name+securitylog.PackedSuffix))
	if err != nil || !bytes.Equal(after, kept) {
		t.Errorf("the archived file changed (%v)", err)
	}
	files, err := RotatedFiles(path, archive)
	if err != nil || len(files) != 2 || !files[0].Packed || !files[1].Packed || files[0].Archived == files[1].Archived {
		t.Errorf("files listed: %+v (%v), want one compressed file in each folder", files, err)
	}
}

// A path through a link names the link target's parent after "..", not the
// folder the link sits in: the archive is another folder, so its files are
// listed and evicted.
func TestSameFolderFollowsLinks(t *testing.T) {
	t.Parallel()
	live, other := t.TempDir(), t.TempDir()
	child := filepath.Join(other, "child")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(child, filepath.Join(live, "link")); err != nil {
		t.Fatal(err)
	}
	archive := live + "/link/.."
	same, err := securitylog.SameFolder(archive, live)
	if err != nil || same {
		t.Fatalf("securitylog.SameFolder(%q, %q) = %v, %v; want false, nil", archive, live, same, err)
	}
}

// A folder that can be searched but not read takes the unlink and refuses the
// folder sync: the eviction still counts, so the next pass does not evict
// another file for the same refused write.
func TestEvictionCountsUnsyncedFile(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root ignores the folder's mode bits")
	}
	a, path, archive := archiving(t, Settings{MaxBytes: 4 << 10, MaxFiles: 64, WhenFull: FullEvict, Append: true})
	t.Cleanup(func() {
		if err := errors.Join(os.Chmod(archive, 0o700), a.Close(context.Background())); err != nil {
			t.Error(err)
		}
	})
	commitUntil(t, a, func() bool { return len(stored(t, path, archive, archive)) >= 1 })
	a.archive.halt(t.Context())
	a.archive.ctx = t.Context()
	oldest := stored(t, path, archive, archive)[0]
	// The mode changes once the folder is open and the record is written.
	a.removal.Lock()
	done := make(chan error, 1)
	go func() {
		done <- a.archive.evict(securitylog.Eviction{File: oldest, Reason: evictPressure, Seen: 3})
	}()
	waitFor(t, time.Now().Add(20*time.Second), "the record", func() bool {
		return slices.ContainsFunc(records(t, path), func(e Event) bool { return e.Kind == KindEvicted && e.File == oldest.Plain() })
	})
	if err := os.Chmod(archive, 0o300); err != nil {
		t.Error(err)
	}
	a.removal.Unlock()
	err := <-done
	if err == nil || fileExists(oldest.Path()) {
		t.Fatalf("eviction error %v, file present %v; want a failed folder sync after the unlink", err, fileExists(oldest.Path()))
	}
	if n, p, seen := a.evictions.Load(), a.archive.pressure.Load(), a.archive.spaceSeen; n != 1 || p != 1 || seen != 3 {
		t.Fatalf("evictions %d, pressure %d, seen %d; want 1, 1 and 3", n, p, seen)
	}
}
