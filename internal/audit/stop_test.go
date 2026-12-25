// A stop during the archiver's pass: it ends at the next safe point.

package audit

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// endingContext ends after its first looks.
type endingContext struct {
	context.Context
	looks atomic.Int64
}

func (c *endingContext) Err() error {
	if c.looks.Add(-1) < 0 {
		return context.Canceled
	}
	return nil
}

func ending(t *testing.T, looks int64) *endingContext {
	t.Helper()
	ctx := &endingContext{Context: t.Context()}
	ctx.looks.Store(looks)
	return ctx
}

func TestStoppedPassMakesNoReserve(t *testing.T) {
	t.Parallel()
	a, path, archive := archiving(t, Settings{MaxBytes: 1 << 20, MaxFiles: 8, WhenFull: FullEvict, Append: true})
	closeLog(t, a)
	a.archive.halt(t.Context())
	a.reservePath, a.evictReservePath = reserveName(path), evictReserveName(path)
	r := newArchiver(a, Storage{Archive: archive, Reserve: 4 << 20})
	r.cancel()
	r.pass()
	if fileExists(a.reservePath) || fileExists(a.evictReservePath) {
		t.Error("a stopped pass made a reserve")
	}
	r.ctx = t.Context()
	r.pass()
	if !fileExists(a.reservePath) || !fileExists(a.evictReservePath) {
		t.Error("a running pass made no reserve")
	}
}

// A copy that a stop cuts leaves the original alone, and no part of itself.
func TestStoppedCopyLeavesNoPart(t *testing.T) {
	t.Parallel()
	for name, plain := range map[string]bool{"packed": false, "plain": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			live, archive := t.TempDir(), t.TempDir()
			path := securitylog.RotatedName(filepath.Join(live, "audit.log"), time.Now())
			if err := os.WriteFile(path, []byte(strings.Repeat("{}\n", 1<<20)), 0o600); err != nil {
				t.Fatal(err)
			}
			f := securitylog.File{Name: filepath.Base(path), Dir: live, Bytes: 3 << 20}
			r := &archiver{log: &AuditLog{}, dir: archive, plain: plain}
			root := opened(t, archive)
			for looks := int64(0); ; looks += 5 {
				r.ctx = ending(t, looks)
				_, err := r.store(f, root)
				if err == nil {
					if looks < 50 {
						t.Errorf("the copy looked at the stop only %d times", looks)
					}
					break
				}
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("after %d looks: %v, want the stop", looks, err)
				}
				if names := folderNames(t, archive); len(names) != 0 {
					t.Fatalf("after %d looks the archive holds %v, want nothing", looks, names)
				}
			}
			if !fileExists(path) || len(folderNames(t, archive)) != 1 {
				t.Errorf("original there %t, archive %v; want both files", fileExists(path), folderNames(t, archive))
			}
		})
	}
}

// A stop between a file's record and its deletion still deletes it. A close
// that ends before that says what it waited for.
func TestStopKeepsRecordAndDeletionTogether(t *testing.T) {
	t.Parallel()
	a, path, archive := archiving(t, Settings{MaxBytes: 4 << 10, MaxFiles: 64, WhenFull: FullEvict, Append: true})
	recorded := func() int {
		n := 0
		for _, e := range records(t, path) {
			if e.Kind == KindArchived {
				n++
			}
		}
		return n
	}
	live := filepath.Dir(path)
	a.removal.Lock() // holds the deletion back
	commitUntil(t, a, func() bool { return len(stored(t, path, archive, live)) >= 1 })
	waitFor(t, time.Now().Add(20*time.Second), "the record", func() bool { return recorded() == 1 })
	first := stored(t, path, archive, live)[0]
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	err := a.Close(ctx)
	a.removal.Unlock()
	if cut, ok := errors.AsType[*drainTimeout](err); !ok || !cut.archiving {
		t.Errorf("close beside a held pass: %v, want it to name the archiver", err)
	}
	shut(t, a)
	if _, err := os.Stat(first.Path()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the recorded file is still there (%v)", err)
	}
}

// Wherever a stop comes, a file that has its record goes, and one that stays
// has none.
func TestRecordedFileIsDeleted(t *testing.T) {
	t.Parallel()
	a, path, archive := archiving(t, Settings{MaxBytes: 1 << 20, MaxFiles: 8, Append: true})
	closeLog(t, a)
	a.archive.halt(t.Context())
	if err := a.Commit(t.Context(), Event{Kind: RequestAdmitted}); err != nil {
		t.Fatal(err)
	}
	rotated := securitylog.RotatedName(path, time.Now())
	if err := os.WriteFile(rotated, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := stored(t, path, archive, filepath.Dir(path))[0]
	for looks := int64(0); fileExists(rotated); looks++ {
		for _, e := range records(t, path) {
			if e.Kind == KindArchived {
				t.Fatalf("a stop after %d looks left a recorded file", looks-1)
			}
		}
		a.archive.ctx = ending(t, looks)
		if err := a.archive.archive(f); err != nil && !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
}
