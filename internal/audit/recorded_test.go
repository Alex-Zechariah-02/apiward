// A full log whose oldest rotated file cannot be deleted.

package audit

import (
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

// receipts counts the receipts of f in the active file.
func receipts(t *testing.T, a *AuditLog, f securitylog.File) (n int) {
	t.Helper()
	for _, e := range records(t, a.path) {
		if e.Kind == KindArchived && e.File == f.Plain() {
			n++
		}
	}
	return n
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
			free := pin(t, first.Path())
			for range 3 {
				r.pass()
			}
			target := filepath.Join(r.dir, r.copyName(first))
			if tc.lost {
				if err := os.Remove(target); err != nil {
					t.Fatal(err)
				}
				r.pass()
			}
			if n := receipts(t, a, first); n != tc.want || !fileExists(first.Path()) {
				t.Errorf("%d receipts, the original there %t; want %d and the original", n, fileExists(first.Path()), tc.want)
			}
			free()
			r.pass()
			if fileExists(first.Path()) || !fileExists(target) {
				t.Errorf("original there %t, copy there %t; want the copy alone", fileExists(first.Path()), fileExists(target))
			}
			waitFor(t, time.Now().Add(20*time.Second), "admission to resume", func() bool {
				return a.Commit(t.Context(), Event{Kind: RequestAdmitted}) == nil
			})
		})
	}
}

// A file that somebody puts at the name of the recorded one is not deleted
// for the receipt of the other.
func TestReplacedFileKeepsItsContent(t *testing.T) {
	t.Parallel()
	a, r := fullLog(t)
	first := stored(t, a.path, r.dir, r.live)[0]
	free := pin(t, first.Path())
	r.pass()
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
