// Another disk that takes the archive's path in the middle of an operation gets
// nothing and loses nothing.

package audit

import (
	"bytes"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// opened is dir as an open folder until the test ends.
func opened(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

// aim makes link name the folder target, as a mount puts another disk at a path.
func aim(t *testing.T, link, target string) {
	t.Helper()
	if err := os.Remove(link); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Error(err)
		return
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(target, link); err != nil {
			t.Error(err)
		}
		return
	}
	// A junction needs no privilege, unlike a symbolic link.
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Errorf("mklink: %v: %s", err, out)
	}
}

// foreignText is what each file on the other disk holds.
const foreignText = "of another log"

// linked is an open log whose archiver, driven by the test alone, reaches its
// archive folder real through link, with two rotated files in the log folder.
// swap puts another disk, which holds files of the same names, at link.
func linked(t *testing.T) (r *archiver, real string, waiting []securitylog.File, swap func(), other string) {
	t.Helper()
	a, path, archive := archiving(t, Settings{MaxBytes: 1 << 20, MaxFiles: 8, WhenFull: FullEvict, Append: true})
	closeLog(t, a)
	if commitN(a, 1) != 1 {
		t.Fatal("a commit was refused")
	}
	a.archive.halt(t.Context())
	base := t.TempDir()
	real, other = filepath.Join(base, "real"), filepath.Join(base, "other")
	if err := errors.Join(os.Mkdir(real, 0o700), os.Mkdir(other, 0o700)); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "archive")
	aim(t, link, real)
	r = newArchiver(a, Storage{Archive: link})
	t.Cleanup(r.cancel)
	at := time.Now().UTC()
	for i := range 2 {
		at = at.Add(time.Millisecond)
		seedEvents(t, securitylog.RotatedName(path, at), Event{Kind: RequestForwarded, RequestID: string(rune('a' + i)), Time: at})
	}
	waiting = stored(t, path, archive, filepath.Dir(path))
	swap = func() {
		texts := map[string]string{identityFile: NewRequestID() + "\n"}
		for _, f := range waiting {
			texts[f.Name+securitylog.PackedSuffix] = foreignText
		}
		for name, text := range texts {
			if err := os.WriteFile(filepath.Join(other, name), []byte(text), 0o600); err != nil {
				t.Error(err)
			}
		}
		aim(t, link, other)
	}
	if !r.usable.Load() || len(waiting) != 2 {
		t.Fatalf("usable %t, waiting %v; want a usable archive and two files", r.usable.Load(), waiting)
	}
	return r, real, waiting, swap, other
}

// untouched checks that the other disk holds what swap wrote and nothing else.
func untouched(t *testing.T, other string, waiting []securitylog.File) {
	t.Helper()
	if names := folderNames(t, other); len(names) != 1+len(waiting) {
		t.Errorf("the other disk holds %v, want only its own %d files", names, 1+len(waiting))
	}
	for _, f := range waiting {
		if got := readText(t, filepath.Join(other, f.Name+securitylog.PackedSuffix)); got != foreignText {
			t.Errorf("%s on the other disk holds %q, want it unchanged", f.Name, got)
		}
	}
}

func TestCopyStaysOffAnotherDisk(t *testing.T) {
	t.Parallel()
	for name, plain := range map[string]bool{"packed": false, "plain": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, _, waiting, swap, other := linked(t)
			r.plain = plain
			swapped := false
			r.ctx = &steppedContext{Context: t.Context(), left: 1, step: func() {
				swapped = true
				swap()
			}}
			if err := r.archive(waiting[0]); !errors.Is(err, securitylog.ErrAway) {
				t.Errorf("archiving: %v, want %v", err, securitylog.ErrAway)
			}
			if !swapped {
				t.Fatal("the copy ended before the disk could go")
			}
			untouched(t, other, waiting)
			if !fileExists(waiting[0].Path()) {
				t.Error("the original is gone")
			}
			for _, e := range records(t, r.log.path) {
				if e.Kind == KindArchived {
					t.Error("the copy was recorded as archived")
				}
			}
		})
	}
}

// The disk goes between the eviction's record and the deletion: the recorded
// file is the one deleted.
func TestEvictionStaysOffAnotherDisk(t *testing.T) {
	t.Parallel()
	r, real, waiting, swap, other := linked(t)
	r.pass()
	name := waiting[0].Name + securitylog.PackedSuffix
	info, err := os.Stat(filepath.Join(real, name))
	if err != nil {
		t.Fatal(err)
	}
	f := waiting[0]
	f.Name, f.Dir, f.Bytes, f.Packed, f.Archived = name, r.dir, info.Size(), true, true
	recorded := func() bool {
		for _, e := range records(t, r.log.path) {
			if e.Kind == KindEvicted {
				return true
			}
		}
		return false
	}
	r.log.removal.Lock() // holds the deletion back
	done := make(chan error, 1)
	go func() { done <- r.evict(securitylog.Eviction{File: f, Reason: evictArchive}) }()
	waitFor(t, time.Now().Add(20*time.Second), "the record", recorded)
	swap()
	r.log.removal.Unlock()
	if err := <-done; err != nil {
		t.Errorf("evicting: %v", err)
	}
	untouched(t, other, waiting)
	if fileExists(filepath.Join(real, name)) {
		t.Error("the recorded file is still in the archive")
	}
}

// The disk goes while the picked file is read: nothing is recorded or deleted.
func TestEvictionEndsWhenTheDiskGoes(t *testing.T) {
	t.Parallel()
	r, real, waiting, swap, other := linked(t)
	r.pass()
	f := waiting[0]
	f.Name, f.Dir, f.Packed, f.Archived = f.Name+securitylog.PackedSuffix, r.dir, true, true
	r.ctx = &steppedContext{Context: t.Context(), left: 1, step: swap}
	if err := r.evict(securitylog.Eviction{File: f, Reason: evictArchive}); !errors.Is(err, securitylog.ErrAway) {
		t.Errorf("evicting: %v, want %v", err, securitylog.ErrAway)
	}
	untouched(t, other, waiting)
	if !fileExists(filepath.Join(real, f.Name)) {
		t.Error("the file is gone from the archive")
	}
	for _, e := range records(t, r.log.path) {
		if e.Kind == KindEvicted {
			t.Error("the eviction was recorded")
		}
	}
}

// A listing of a folder that is not the archive is not counted.
func TestAwayArchiveIsNotMeasured(t *testing.T) {
	t.Parallel()
	r, _, _, swap, _ := linked(t)
	r.pass()
	before := r.stored.Load()
	swap()
	if err := r.measureArchive(); !errors.Is(err, securitylog.ErrAway) {
		t.Errorf("measuring: %v, want %v", err, securitylog.ErrAway)
	}
	if got := r.stored.Load(); got != before || got == 0 {
		t.Errorf("%d bytes counted, want the last reading %d", got, before)
	}
}

// The disk goes inside a pass, and the next pass finds it away too.
func TestDisconnectInsideAPassIsLoggedOnce(t *testing.T) {
	// Serial: temporarily owns the process-wide default logger.
	r, real, waiting, swap, _ := linked(t)
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	r.log.removal.Lock() // holds the pass at its first deletion
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.pass()
	}()
	copied := filepath.Join(real, waiting[0].Name+securitylog.PackedSuffix)
	waitFor(t, time.Now().Add(20*time.Second), "the first copy", func() bool { return fileExists(copied) })
	swap()
	r.log.removal.Unlock()
	<-done
	r.reportEviction(waiting[1], r.own.Check())
	r.pass()
	Flush(time.Minute)
	if n := strings.Count(output.String(), "is not the folder that"); n != 1 {
		t.Errorf("the cause was logged %d times, want once:\n%s", n, output.String())
	}
}
