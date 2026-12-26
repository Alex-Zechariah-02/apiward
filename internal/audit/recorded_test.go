// A full log whose oldest rotated file cannot be deleted.

package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// pin keeps the file at path from being deleted until the function it returns.
func pin(t *testing.T, path string) (free func()) {
	t.Helper()
	if runtime.GOOS == "windows" {
		// os.Open does not share deletion.
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := file.Close(); err != nil {
				t.Error(err)
			}
		}
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores the folder's mode bits")
	}
	mode := func(mode os.FileMode) {
		if err := os.Chmod(filepath.Dir(path), mode); err != nil {
			t.Error(err)
		}
	}
	mode(0o500)
	t.Cleanup(func() { mode(0o700) })
	return func() { mode(0o700) }
}

// receipts counts the receipts of f in every file of the log but f itself.
func (r *archiver) receipts(t *testing.T, f securitylog.File) (n int) {
	t.Helper()
	paths := []string{r.log.path}
	for _, dir := range []string{r.live, r.dir} {
		for _, other := range stored(t, r.log.path, r.dir, dir) {
			if other.Plain() != f.Plain() {
				paths = append(paths, other.Path())
			}
		}
	}
	for _, path := range paths {
		for _, e := range records(t, path) {
			if e.Kind == KindArchived && e.File == f.Plain() {
				n++
			}
		}
	}
	return n
}

// undeleted runs a pass in which f gets its copy and its receipt and is opened
// before its deletion, which then fails until free.
func undeleted(t *testing.T, a *AuditLog, r *archiver, f securitylog.File) (p *recorded, free func()) {
	t.Helper()
	a.removal.Lock() // holds the deletion back
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.pass()
	}()
	waitFor(t, time.Now().Add(20*time.Second), "the receipt", func() bool {
		data, err := os.ReadFile(a.path)
		return err == nil && bytes.Contains(data, []byte(`"`+KindArchived+`"`)) && bytes.Contains(data, []byte(`"`+f.Plain()+`"`))
	})
	free = pin(t, f.Path())
	a.removal.Unlock()
	<-done
	p = r.recorded[f.Name]
	if p == nil || p.state != fileRecorded || p.wait != firstRest {
		t.Fatalf("the file with a failed deletion is remembered as %+v, want it recorded and at rest", p)
	}
	return p, free
}

// Each pass retries the deletion alone, and a copy that is gone is made again.
func TestUndeletableFileGetsOneReceipt(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		plain, lost bool
		want        int
	}{"packed": {want: 1}, "plain": {plain: true, want: 1}, "lost copy": {lost: true, want: 2}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, r := fullLog(t)
			r.plain = tc.plain
			first := stored(t, a.path, r.dir, r.live)[0]
			p, free := undeleted(t, a, r, first)
			target := filepath.Join(r.dir, r.copyName(first))
			if tc.lost {
				if err := os.Remove(target); err != nil {
					t.Fatal(err)
				}
			}
			p.next = time.Now()
			for range 3 {
				r.pass()
			}
			if n := r.receipts(t, first); n != 1 || !fileExists(first.Path()) {
				t.Errorf("%d receipts, the original there %t; want 1 and the original", n, fileExists(first.Path()))
			}
			free()
			r.pass()
			if n := r.receipts(t, first); n != tc.want {
				t.Errorf("%d receipts after the deletion, want %d", n, tc.want)
			}
			if fileExists(first.Path()) || !fileExists(target) {
				t.Errorf("original there %t, copy there %t; want the copy alone", fileExists(first.Path()), fileExists(target))
			}
			waitFor(t, time.Now().Add(20*time.Second), "admission to resume", func() bool {
				return a.Commit(t.Context(), Event{Kind: RequestAdmitted}) == nil
			})
		})
	}
}

// quietly gives the file at path the content that change makes of the present
// one, and keeps its size and time.
func quietly(t *testing.T, path string, change func([]byte)) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	change(data)
	if err := errors.Join(os.WriteFile(path, data, 0o600), os.Chtimes(path, info.ModTime(), info.ModTime())); err != nil {
		t.Fatal(err)
	}
}

// damage changes one byte of the file's content, past a compressed file's header.
func damage(data []byte) { data[len(data)*3/4] ^= 0xff }

// overwrite makes the content another valid one of the same length.
func overwrite(data []byte) {
	for i := range data {
		data[i] = ' '
	}
	copy(data, "{}")
	data[len(data)-1] = '\n'
}

// kept reports whether text can be read from the original f or a copy of it.
func (r *archiver) kept(f securitylog.File, text string) bool {
	packed := f.Name + securitylog.PackedSuffix
	for _, path := range []string{f.Path(), filepath.Join(r.live, packed), filepath.Join(r.dir, f.Name), filepath.Join(r.dir, packed)} {
		if data, err := ReadContent(path); err == nil && string(data) == text {
			return true
		}
	}
	return false
}

// The copy or the original changes, with its size and time kept, while the
// original cannot be deleted: what the original holds is never lost.
func TestDeletionNeedsAProvedCopy(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ plain, original bool }{
		"compressed copy damaged": {}, "plain copy damaged": {plain: true},
		"original replaced": {original: true}, "original of a plain copy replaced": {plain: true, original: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, r := fullLog(t)
			r.plain = tc.plain
			first := stored(t, a.path, r.dir, r.live)[0]
			p, free := undeleted(t, a, r, first)
			p.next = time.Now()
			if tc.original {
				free()
				quietly(t, first.Path(), overwrite)
			} else {
				quietly(t, filepath.Join(r.dir, r.copyName(first)), damage)
			}
			data, err := os.ReadFile(first.Path())
			if err != nil {
				t.Fatal(err)
			}
			if !tc.original {
				// While the deletion cannot work, no pass reads the copy, so none finds the damage.
				r.pass()
				if n := r.receipts(t, first); n != 1 {
					t.Errorf("%d receipts of the pinned file, want 1", n)
				}
				free()
			}
			r.pass()
			if !r.kept(first, string(data)) {
				t.Error("the original's content is lost")
			}
			if !tc.plain && fileExists(first.Path()) {
				t.Error("the original is still there after a new copy")
			}
		})
	}
}

// A deletion that fails after its proof is not proved again at each pass.
func TestFailedDeletionWaitsForItsNextProof(t *testing.T) {
	t.Parallel()
	a, r := fullLog(t)
	first := stored(t, a.path, r.dir, r.live)[0]
	p, free := undeleted(t, a, r, first)
	free()
	r.pass()
	if !fileExists(first.Path()) {
		t.Error("the pass after a failed deletion proved the copy again")
	}
	if n := r.receipts(t, first); n != 1 {
		t.Errorf("%d receipts, want 1", n)
	}
	p.next = time.Now()
	r.pass()
	if fileExists(first.Path()) {
		t.Error("the original is still there after its rest")
	}
}

// A file that somebody puts at the name of the recorded one is not deleted
// for the receipt of the other.
func TestReplacedFileKeepsItsContent(t *testing.T) {
	t.Parallel()
	a, r := fullLog(t)
	first := stored(t, a.path, r.dir, r.live)[0]
	_, free := undeleted(t, a, r, first)
	free()
	const other = "{}\n"
	if err := os.WriteFile(first.Path(), []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	r.pass()
	// The archive holds the recorded file under that name, so this one stays in the log folder, compressed.
	if data, err := ReadContent(first.Path() + securitylog.PackedSuffix); err != nil || string(data) != other {
		t.Errorf("the other file reads %q (%v), want it kept", data, err)
	}
}
