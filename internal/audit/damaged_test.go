// A damaged original never replaces the copy that the archive holds.

package audit

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func readBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A file that was compressed in the log folder moves and cannot be deleted; then
// one of the two is damaged, with its size and time kept.
func TestTheWholeOneOfTwoStays(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ original, restart bool }{
		"original damaged": {original: true}, "original damaged, restart": {original: true, restart: true}, "copy damaged": {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, r := fullLog(t)
			plain := stored(t, a.path, r.dir, r.live)[0]
			if _, err := pack(t.Context(), plain.Path(), r.live, unboundedArchive); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(plain.Path()); err != nil {
				t.Fatal(err)
			}
			first := stored(t, a.path, r.dir, r.live)[0]
			if !first.Packed {
				t.Fatalf("the oldest file is %s, want the compressed one", first.Name)
			}
			target := filepath.Join(r.dir, first.Name)
			p, free := undeleted(t, a, r, first)
			whole := readBytes(t, target)
			free()
			p.next = time.Now()
			if tc.original {
				quietly(t, first.Path(), damage)
			} else {
				quietly(t, target, damage)
			}
			if tc.restart {
				clear(r.recorded)
			}
			for range 2 {
				r.pass()
			}
			if !bytes.Equal(readBytes(t, target), whole) {
				t.Error("the archive holds a damaged file")
			}
			want := 2
			if tc.original {
				want = 1
			}
			if n := r.receipts(t, first); n != want || fileExists(first.Path()) != tc.original {
				t.Errorf("%d receipts, the original there %t; want %d, %t", n, fileExists(first.Path()), want, tc.original)
			}
		})
	}
}

// changing changes the source once its copy is begun.
type changing struct {
	context.Context
	change func()
}

func (c changing) Err() error {
	c.change()
	return c.Context.Err()
}

// The file changes between the reading that describes it and the one that copies
// it: a copy of the first content stays.
func TestCopyOfAChangedFileReplacesNothing(t *testing.T) {
	t.Parallel()
	for name, plain := range map[string]bool{"compressed": false, "plain": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			live, archive := t.TempDir(), t.TempDir()
			f := securitylog.File{Name: "audit.log.1", Dir: live, Bytes: 9}
			if err := os.WriteFile(f.Path(), []byte("{\"a\": 1}\n")[:9], 0o600); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(archive)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			})
			store := func(ctx context.Context) error {
				var err error
				if plain {
					_, err = place(ctx, f, root)
				} else {
					_, err = packInto(ctx, f.Path(), root, unboundedArchive)
				}
				return err
			}
			if err := store(t.Context()); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(archive, f.Name)
			if !plain {
				target += securitylog.PackedSuffix
			}
			whole, changed := readBytes(t, target), false
			ctx := changing{t.Context(), func() {
				begun, err := filepath.Glob(target + ".*.tmp")
				if err != nil {
					t.Error(err)
				}
				if len(begun) == 0 || changed {
					return
				}
				changed = true
				quietly(t, f.Path(), overwrite)
			}}
			if err := store(ctx); !errors.Is(err, errDamaged) || !changed {
				t.Errorf("storing the changed file (changed %t): %v, want %v", changed, err, errDamaged)
			}
			if !bytes.Equal(readBytes(t, target), whole) {
				t.Error("the copy was replaced")
			}
		})
	}
}

// The original changes after the proof, while a snapshot holds its deletion back.
func TestDeletionLooksAtTheFileLast(t *testing.T) {
	t.Parallel()
	a, r := fullLog(t)
	first := stored(t, a.path, r.dir, r.live)[0]
	p, free := undeleted(t, a, r, first)
	free()
	p.next = time.Now()
	a.removal.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.pass()
	}()
	<-time.After(removalWait)
	err := os.WriteFile(first.Path(), []byte("{}\n"), 0o600)
	a.removal.Unlock()
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if !r.kept(first, "{}\n") {
		t.Error("the new content is lost")
	}
}
