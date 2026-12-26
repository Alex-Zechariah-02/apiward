// The files of a name can change between the look that decides about them and the
// act on them: another file is never deleted or replaced for the one before.

package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// swap puts another file at path that holds what change makes of the present
// content, with the size and time of the present one.
func swap(t *testing.T, path string, change func([]byte)) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	data := readBytes(t, path)
	change(data)
	other := path + "-other"
	if err := errors.Join(os.WriteFile(other, data, 0o600), os.Chtimes(other, info.ModTime(), info.ModTime()), os.Rename(other, path)); err != nil {
		t.Fatal(err)
	}
}

// One of the two files changes after the proof: while a snapshot holds the first
// deletion back, or just before a retried one.
func TestDeletionLooksAtBothFilesLast(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(t *testing.T, original, copied string)
	}{
		"copy deleted": {func(t *testing.T, _, copied string) {
			if err := os.Remove(copied); err != nil {
				t.Fatal(err)
			}
		}},
		"copy damaged":      {func(t *testing.T, _, copied string) { swap(t, copied, damage) }},
		"original replaced": {func(t *testing.T, original, _ string) { swap(t, original, overwrite) }},
	} {
		for turn, retry := range map[string]bool{"first try": false, "retry": true} {
			t.Run(name+", "+turn, func(t *testing.T) {
				t.Parallel()
				a, r := fullLog(t)
				first := stored(t, a.path, r.dir, r.live)[0]
				var finish func()
				if retry {
					p, free := undeleted(t, a, r, first)
					free()
					if proved, err := r.proved(first, p); !proved || err != nil {
						t.Fatalf("the unchanged files are proven: %t, %v", proved, err)
					}
					finish = func() {
						if err := r.release(first, p); !errors.Is(err, errUndeleted) {
							t.Errorf("deleting after a change: %v, want %v", err, errUndeleted)
						}
					}
				} else {
					a.removal.Lock()
					done := make(chan struct{})
					go func() {
						defer close(done)
						r.pass()
					}()
					waitFor(t, time.Now().Add(20*time.Second), "the receipt", func() bool { return r.receipts(t, first) == 1 })
					finish = func() {
						a.removal.Unlock()
						<-done
					}
				}
				tc.change(t, first.Path(), filepath.Join(r.dir, r.copyName(first)))
				want := readBytes(t, first.Path())
				finish()
				if !fileExists(first.Path()) || !bytes.Equal(readBytes(t, first.Path()), want) {
					t.Error("the original was deleted without its copy")
				}
			})
		}
	}
}

// Another file gets the name of the copy while the copy is written: it stays, and
// so does the original.
func TestCopySparesALateFile(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ plain, held bool }{
		"compressed": {}, "plain": {plain: true}, "compressed over a copy": {held: true}, "plain over a copy": {plain: true, held: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			live, archive := t.TempDir(), t.TempDir()
			f := securitylog.File{Name: "audit.log.1", Dir: live, Bytes: 3}
			if err := os.WriteFile(f.Path(), []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			target, begun := filepath.Join(archive, f.Name), false
			if !tc.plain {
				target += securitylog.PackedSuffix
			}
			root := opened(t, archive)
			ctx := changing{t.Context(), func() {
				left, err := filepath.Glob(target + ".*.tmp")
				if err != nil {
					t.Error(err)
				}
				if len(left) == 0 || begun {
					return
				}
				begun = true
				if err := os.WriteFile(target, []byte("foreign"), 0o600); err != nil {
					t.Error(err)
				}
			}}
			store := func(r *archiver) error {
				_, err := r.store(f, root)
				return err
			}
			r := &archiver{log: &AuditLog{}, live: live, dir: archive, plain: tc.plain, ctx: t.Context()}
			if tc.held {
				if err := store(r); err != nil {
					t.Fatal(err)
				}
			}
			r.ctx = ctx
			if err := store(r); !errors.Is(err, errNameTaken) || !begun {
				t.Errorf("storing beside the late file (it came: %t): %v, want %v", begun, err, errNameTaken)
			}
			if got := string(readBytes(t, target)); got != "foreign" {
				t.Errorf("the late file holds %q", got)
			}
			if names := folderNames(t, archive); len(names) != 1 || !fileExists(f.Path()) {
				t.Errorf("the archive holds %v, the original there %t; want the late file alone, and the original", names, fileExists(f.Path()))
			}
		})
	}
}

// An eviction record names one file: another that takes its name meanwhile stays.
func TestEvictionLooksAtTheFileLast(t *testing.T) {
	t.Parallel()
	a, path, _ := archiving(t, Settings{MaxBytes: 1 << 20, MaxFiles: 8, WhenFull: FullEvict, Append: true})
	closeLog(t, a)
	a.archive.halt(t.Context())
	a.archive.ctx = t.Context()
	name := securitylog.RotatedName(path, time.Unix(0, 0))
	if err := os.WriteFile(name, []byte("{\"a\": 1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := securitylog.File{Name: filepath.Base(name), Dir: filepath.Dir(path), Bytes: 9}
	a.removal.Lock()
	done := make(chan error, 1)
	go func() { done <- a.archive.evict(securitylog.Eviction{File: f, Reason: evictLog}) }()
	waitFor(t, time.Now().Add(20*time.Second), "the record", func() bool {
		return bytes.Contains(readBytes(t, path), []byte(`"`+KindEvicted+`"`))
	})
	swap(t, name, overwrite)
	a.removal.Unlock()
	if err := <-done; !errors.Is(err, securitylog.ErrUnreadable) {
		t.Errorf("evicting the file that changed: %v, want %v, which lets the pass go on", err, securitylog.ErrUnreadable)
	}
	if !fileExists(name) {
		t.Error("the other file was deleted")
	}
}
