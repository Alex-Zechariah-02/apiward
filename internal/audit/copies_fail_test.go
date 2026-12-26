// Copies that fail although the archive folder takes a small write: whose fault it
// is, and what the readers get meanwhile.

package audit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// fullDisk is the system's error for a disk without space.
func fullDisk() error {
	if runtime.GOOS == "windows" {
		return syscall.Errno(112) // ERROR_DISK_FULL
	}
	return syscall.ENOSPC
}

// refused ends the turn of f as a copy into the archive that failed with cause.
func (r *archiver) refused(t *testing.T, f securitylog.File, cause error) {
	t.Helper()
	p, _, err := r.begin(f)
	if err == nil {
		err = r.decide(f, p, fmt.Errorf("%w: %w", errStore, cause))
	}
	if err != nil {
		t.Errorf("the pass ends: %v", err)
	}
}

func TestCopiesThatFailMakeTheArchiveUnusable(t *testing.T) {
	t.Parallel()
	unknown := errors.New("unknown")
	for name, tc := range map[string]struct {
		fail   func(t *testing.T, r *archiver, files []securitylog.File)
		usable bool
	}{
		"one file twice": {usable: true, fail: func(t *testing.T, r *archiver, files []securitylog.File) {
			r.refused(t, files[0], unknown)
			r.refused(t, files[0], unknown)
		}},
		"two files with a copy between": {usable: true, fail: func(t *testing.T, r *archiver, files []securitylog.File) {
			r.refused(t, files[0], unknown)
			if err := r.archive(files[1]); err != nil || fileExists(files[1].Path()) {
				t.Fatalf("archiving the second file: %v", err)
			}
			r.refused(t, files[2], unknown)
		}},
		"two files in a row": {fail: func(t *testing.T, r *archiver, files []securitylog.File) {
			r.refused(t, files[0], unknown)
			r.refused(t, files[1], unknown)
		}},
		"no space": {fail: func(t *testing.T, r *archiver, files []securitylog.File) {
			r.refused(t, files[0], fullDisk())
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, r := fullLog(t)
			seedEvents(t, securitylog.RotatedName(a.path, time.Now().Add(time.Second)), Event{Kind: RequestForwarded, RequestID: "a", Time: time.Now().UTC()})
			files := stored(t, a.path, r.dir, r.live)
			tc.fail(t, r, files)
			r.check() // the small write works
			if r.usable.Load() != tc.usable {
				t.Fatalf("the archive is usable %t, want %t", r.usable.Load(), tc.usable)
			}
			if tc.usable {
				return
			}
			// A plain file is compressed in the log folder; moving that one shows that copies work.
			for range 3 {
				r.pass()
			}
			if !r.usable.Load() {
				t.Error("the archive is not usable once copies work")
			}
			for _, f := range files {
				if fileExists(f.Path()) || !fileExists(filepath.Join(r.dir, r.copyName(f))) {
					t.Errorf("%s is not in the archive once copies work", f.Name)
				}
			}
		})
	}
}

// The folder takes the small file and no copy, as each copy's temporary name is
// too long for it.
func TestArchiveThatTakesNoCopyIsNotUsable(t *testing.T) {
	t.Parallel()
	const longest = 255 // bytes in a file name
	dir := t.TempDir()
	stem := longest - len("-2006-01-02T15-04-05.000.log") - len(securitylog.PackedSuffix) - 1
	path, archive := filepath.Join(dir, strings.Repeat("a", stem)+".log"), filepath.Join(dir, "archive")
	a := OpenAudit(path, Settings{MaxBytes: 4 << 10, MaxFiles: 8, WhenFull: FullEvict, Append: true, Storage: Storage{Archive: archive}})
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	a.archive.halt(t.Context())
	commitUntil(t, a, func() bool { return len(stored(t, path, archive, dir)) >= 3 })
	r := newArchiver(a, Storage{Archive: archive})
	t.Cleanup(r.cancel)
	for range 2 {
		r.pass()
		if r.usable.Load() {
			t.Error("the archive is reported usable")
		}
	}
}

// Only what a file holds is damage; the system can refuse a whole file.
func TestReadErrorIsNoDamage(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		put  func(path string) error
		want error
	}{
		"not readable": {func(path string) error { return os.Mkdir(path, 0o700) }, errUnread},
		"not gzip":     {func(path string) error { return os.WriteFile(path, []byte("text"), 0o600) }, errDamaged},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := securitylog.File{Name: "audit.log.1" + securitylog.PackedSuffix, Dir: t.TempDir(), Packed: true}
			if err := tc.put(f.Path()); err != nil {
				t.Fatal(err)
			}
			if _, err := place(t.Context(), f, opened(t, t.TempDir())); !errors.Is(err, tc.want) {
				t.Errorf("reading the file: %v, want %v", err, tc.want)
			}
		})
	}
}

// Somebody opens the file while it is copied: it stays, without a receipt.
func TestFileOpenedDuringItsCopyGetsNoReceipt(t *testing.T) {
	t.Parallel()
	a, r := fullLog(t)
	first := stored(t, a.path, r.dir, r.live)[0]
	target := filepath.Join(r.dir, r.copyName(first))
	var free func()
	r.ctx = changing{t.Context(), func() {
		if begun, err := filepath.Glob(target + ".*.tmp"); err == nil && len(begun) > 0 && free == nil {
			free = pin(t, first.Path())
		}
	}}
	err := r.archive(first)
	if free == nil {
		t.Fatal("the copy ended before the file was opened")
	}
	if p := r.recorded[first.Name]; err != nil || p == nil || p.state != fileNew || p.wait != firstRest || r.receipts(t, first) != 0 {
		t.Errorf("the file is remembered as %+v (%v), with %d receipts; want it new, at rest and none", p, err, r.receipts(t, first))
	}
	free()
	r.recorded[first.Name].next = r.recorded[first.Name].changed
	r.pass()
	if n := r.receipts(t, first); n != 1 || fileExists(first.Path()) {
		t.Errorf("%d receipts, the original there %t; want one and the copy alone", n, fileExists(first.Path()))
	}
}

// Another program holds the copy that must be made again: the original stays.
func TestBusyCopyIsNotReplaced(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "windows" {
		t.Skip("an open file is replaced")
	}
	a, r := fullLog(t)
	files := stored(t, a.path, r.dir, r.live)
	f := &faulty{T: t, log: a, r: r, file: files[0], copied: filepath.Join(r.dir, r.copyName(files[0]))}
	f.store()
	free := pin(t, f.copied)
	r.pass()
	if p := r.recorded[files[0].Name]; !fileExists(files[0].Path()) || p == nil || p.state != fileNew || p.wait != firstRest {
		t.Errorf("the file is remembered as %+v, want it new and at rest", p)
	}
	if fileExists(files[1].Path()) || !r.usable.Load() {
		t.Errorf("the next file there %t, the archive usable %t; want it archived, and usable", fileExists(files[1].Path()), r.usable.Load())
	}
	free()
}

// A damaged file that is held open never has its turn, and the readers still get
// the whole copy.
func TestHeldDamagedFileIsHidden(t *testing.T) {
	t.Parallel()
	a, r := fullLog(t)
	f := &faulty{T: t, log: a, r: r, file: stored(t, a.path, r.dir, r.live)[0]}
	f.pack()
	f.store()
	quietly(t, f.file.Path(), damage)
	free := pin(t, f.file.Path())
	r.pass()
	free()
	if p := r.recorded[f.file.Name]; p == nil || p.state != fileHeld {
		t.Fatalf("the file is remembered as %+v, want it held", p)
	}
	a.archive.known.Store(r.known.Load()) // the log's own archiver was stopped
	if err := a.Snapshot(t.Context(), func(s Snapshot) error {
		if len(s.Hidden) != 1 || s.Hidden[0].Path() != f.file.Path() || len(s.Unproven) != 0 {
			t.Errorf("hidden %v, unproven %v; want the damaged file hidden for its copy", s.Hidden, s.Unproven)
		}
		return s.Active.Close()
	}); err != nil {
		t.Fatal(err)
	}
}
