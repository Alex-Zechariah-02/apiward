// The first change of the log at a start: nothing changes before the whole log is read,
// a file that fails its first sync is replaced, and what the start owes is saved once.

package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// The first attempt cannot read an older file, and the second one meets a sync that
// fails. What the last run left open is still marked, once, in the replacement.
func TestInterruptedOpeningKeepsUnknownOutcomes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.log")
		seedEvents(t, path, Event{Kind: RequestAdmitted, RequestID: "open", Time: time.Now().UTC()})
		// A crash leaves zeros that the log filled the file with.
		before := append(readBytes(t, path), make([]byte, 100)...)
		if err := os.WriteFile(path, before, 0o600); err != nil {
			t.Fatal(err)
		}
		damaged := securitylog.RotatedName(path, time.Now().Add(-time.Second)) + securitylog.PackedSuffix
		if err := os.WriteFile(damaged, []byte("not gzip"), 0o600); err != nil {
			t.Fatal(err)
		}
		var syncs atomic.Int32
		var first *os.File
		a := openTest(t, path, Settings{OutcomeWindow: time.Minute}, func(a *AuditLog) {
			a.opener = func(name string, flag int, perm os.FileMode) (*os.File, error) {
				file, err := os.OpenFile(name, flag, perm)
				if first == nil {
					first = file
				}
				return file, err
			}
			a.syncer = func(*os.File) error {
				syncs.Add(1)
				return errTest
			}
		}, false)
		defer finish(t, a)
		if got := readBytes(t, path); !bytes.Equal(got, before) || syncs.Load() != 0 {
			t.Errorf("an attempt that failed left %d bytes and %d syncs, want the %d bytes of before", len(got), syncs.Load(), len(before))
		}
		if err := first.Close(); !errors.Is(err, os.ErrClosed) {
			t.Errorf("an attempt that failed left its file open (%v)", err)
		}
		if err := os.Remove(damaged); err != nil {
			t.Fatal(err)
		}
		synctest.Sleep(spaceRetry)
		if err := a.OpenErr(); a.Failed() || err != nil || syncs.Load() != 1 {
			t.Fatalf("the log is not open after %d syncs: %v", syncs.Load(), err)
		}
		shut(t, a)
		got := records(t, a.path)
		if want := []string{KindRecovered, RequestUnknown, KindReconciled}; !slices.Equal(kinds(got), want) || got[1].RequestID != "open" {
			t.Errorf("the replacement holds %v, want %v about the request", kinds(got), want)
		}
	})
}

// What the file held before the start can be unsynced. A file that fails its first
// sync, or that another program changes meanwhile, is replaced and named.
func TestFailedFirstSyncReplaces(t *testing.T) {
	t.Parallel()
	const torn = `{"schema":8,"kind":"request.adm`
	for name, tc := range map[string]struct {
		tail    string
		err     error
		changed bool // the sync works, and the file grows during it
	}{
		"whole file":   {err: errTest},
		"torn record":  {tail: torn, err: errTest},
		"zero tail":    {tail: "\x00\x00\x00", err: errTest},
		"full disk":    {tail: torn, err: diskFullError()},
		"file changed": {changed: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "audit.log")
			seedEvents(t, path, Event{Kind: RequestAdmitted, Time: time.Now().UTC()})
			whole := string(readBytes(t, path))
			if err := os.WriteFile(path, []byte(whole+tc.tail), 0o600); err != nil {
				t.Fatal(err)
			}
			end := int64(len(whole))
			want := []string{KindRecovered}
			if tc.tail == torn {
				end += int64(len(torn))
				want = append(want, KindRecovered)
			}
			a := openTest(t, path, Settings{}, func(a *AuditLog) {
				a.syncer = func(file *os.File) error {
					if tc.changed {
						return errors.Join(file.Sync(), os.WriteFile(path, []byte(whole+whole), 0o600))
					}
					return tc.err
				}
			}, true)
			shut(t, a)
			files := rotated(t, a.path)
			if len(files) != 1 {
				t.Fatalf("rotated files %v, want the replaced one", files)
			}
			got := records(t, a.path)
			if !slices.Equal(kinds(got), want) || got[0].Reason != reasonSync || got[0].File != filepath.Base(files[0]) || got[0].Offset != end {
				t.Errorf("the replacement holds %+v, want %v that name %s at %d", got, want, files[0], end)
			}
		})
	}
}

// The records that the start owes find no room: the file is open and the log full.
func TestOpeningOfAFullFolder(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.log")
		now := time.Now().UTC()
		older := securitylog.RotatedName(path, now.Add(-time.Minute))
		seedEvents(t, older, Event{Kind: RequestForwarded, Time: now.Add(-time.Minute)})
		seedEvents(t, path, Event{Kind: RequestAdmitted, RequestID: "open", Time: now})
		a := newLog(path, Settings{MaxBytes: int64(len(readBytes(t, path))), MaxFiles: 2, OutcomeWindow: time.Second, Append: true})
		a.start(Settings{}, nil)
		defer finish(t, a)
		if err := a.OpenErr(); err != nil || a.currentHealth() != healthFull || !a.Failed() {
			t.Fatalf("state %d (%v), want an open log that is full", a.currentHealth(), err)
		}
		if err := os.Remove(older); err != nil {
			t.Fatal(err)
		}
		synctest.Sleep(spaceRetry)
		if a.Failed() {
			t.Errorf("state %d with room in the folder", a.currentHealth())
		}
		// So small a folder is full again at the closing batch.
		finish(t, a)
		var unknown int
		for _, name := range append(rotated(t, a.path), a.path) {
			for _, e := range records(t, name) {
				if e.Kind == RequestUnknown {
					unknown++
				}
			}
		}
		if unknown != 1 {
			t.Errorf("%d unknown outcomes, want 1", unknown)
		}
	})
}
