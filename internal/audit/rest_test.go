// A file that a pass cannot finish rests for a growing time and holds back no
// other file.

package audit

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestRestGrowsToItsLimit(t *testing.T) {
	t.Parallel()
	var p recorded
	for want := firstRest; want < longRest; want *= 2 {
		p.rest()
		if left := time.Until(p.next); p.wait != want || left > want || left < want/2 {
			t.Fatalf("the file rests %v, %v left; want %v", p.wait, left, want)
		}
	}
	for range 2 {
		if p.rest(); p.wait != longRest {
			t.Errorf("the file rests %v, want at most %v", p.wait, longRest)
		}
	}
}

func TestUndeletableFileHoldsBackNoOther(t *testing.T) {
	t.Parallel()
	a, r := fullLog(t)
	files := stored(t, a.path, r.dir, r.live)
	free := pin(t, files[0].Path())
	r.pass()
	// Elsewhere the folder's mode holds every file.
	if runtime.GOOS == "windows" && (fileExists(files[1].Path()) || r.receipts(t, files[1]) != 1) {
		t.Error("the file after the held one is not archived")
	}
	free()
	r.pass()
	if fileExists(files[0].Path()) || fileExists(files[1].Path()) {
		t.Error("an original is still there")
	}
	if len(r.recorded) != 0 {
		t.Errorf("%d files are still remembered, want none", len(r.recorded))
	}
}

// A file that cannot be deleted is neither copied nor recorded, however often the
// gateway starts, so it uses no room that receipts need.
func TestHeldFileCostsNoReceipt(t *testing.T) {
	t.Parallel()
	a, r := fullLog(t)
	first := stored(t, a.path, r.dir, r.live)[0]
	free := pin(t, first.Path())
	for range 5 {
		clear(r.recorded)
		r.pass()
	}
	if p := r.recorded[first.Name]; p == nil || p.state != fileHeld || p.wait != 0 {
		t.Errorf("the held file is remembered as %+v, want it held and tried at each pass", p)
	}
	if n := r.receipts(t, first); n != 0 || fileExists(filepath.Join(r.dir, r.copyName(first))) {
		t.Errorf("%d receipts, want none and no copy", n)
	}
	free()
	r.pass()
	if fileExists(first.Path()) {
		t.Error("the file is still there once nobody holds it")
	}
}

// Another file at the name does not wait for the rest of the one before, and a
// file that somebody took away is forgotten.
func TestRestEndsWithItsFile(t *testing.T) {
	t.Parallel()
	for name, taken := range map[string]bool{"changed": false, "taken away": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, r := fullLog(t)
			first := stored(t, a.path, r.dir, r.live)[0]
			p, free := undeleted(t, a, r, first)
			free()
			if r.pass(); !fileExists(first.Path()) {
				t.Fatal("the resting file was deleted")
			}
			var err error
			if taken {
				err = os.Remove(first.Path())
			} else {
				err = os.Chtimes(first.Path(), time.Time{}, p.changed.Add(time.Hour))
			}
			if err != nil {
				t.Fatal(err)
			}
			r.pass()
			if fileExists(first.Path()) || r.recorded[first.Name] != nil {
				t.Error("the file still rests")
			}
		})
	}
}

// The archive is away and the compressed file beside the original is damaged:
// the original stays, and the files after it are compressed.
func TestDamagedLiveCopyHoldsBackNoOther(t *testing.T) {
	t.Parallel()
	a, first := fullLog(t)
	files := stored(t, a.path, first.dir, first.live)
	blocker := filepath.Join(t.TempDir(), "blocker")
	damaged := files[0].Path() + securitylog.PackedSuffix
	for _, path := range []string{blocker, damaged} {
		if err := os.WriteFile(path, []byte("no gzip"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := newArchiver(a, Storage{Archive: filepath.Join(blocker, "archive")})
	t.Cleanup(r.cancel)
	r.pass()
	if !fileExists(files[0].Path()) || fileExists(files[1].Path()) || !fileExists(files[1].Path()+securitylog.PackedSuffix) {
		t.Errorf("originals there: %t, %t; want the first alone, and the second compressed", fileExists(files[0].Path()), fileExists(files[1].Path()))
	}
	if data, err := os.ReadFile(damaged); err != nil || string(data) != "no gzip" {
		t.Errorf("the damaged file holds %q (%v), want it unchanged", data, err)
	}
}
