// The opening of the log: a gateway starts without a log that it cannot open yet, tries
// again each second and goes on in the file that it finds.

package audit

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

var errTest = errors.New("test: broken")

// openTest opens the log at path, changed by prepare unless that is nil, whose first
// attempt must end as open says.
func openTest(t *testing.T, path string, s Settings, prepare func(*AuditLog), open bool) *AuditLog {
	t.Helper()
	if s.MaxBytes == 0 {
		s.MaxBytes, s.MaxFiles = DefaultAuditBytes, 64
	}
	s.Append = true
	a := newLog(path, s)
	if prepare != nil {
		prepare(a)
	}
	a.start(s, nil)
	if got := a.OpenErr() == nil; got != open || a.Failed() == open {
		finish(t, a)
		t.Fatalf("the log is open: %t, want %t (%v)", got, open, a.OpenErr())
	}
	return a
}

// finish ends a log whose stop the test judges elsewhere or not at all.
func finish(t *testing.T, a *AuditLog) {
	t.Helper()
	if err := a.Close(context.Background()); err != nil {
		t.Log(err)
	}
}

func makeFolder(t *testing.T, dir string) {
	t.Helper()
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestOpeningRecovers(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"missing folder", "file that does not open", "cause from before"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "log")
				path := filepath.Join(dir, "audit.log")
				var broken atomic.Bool
				prepare := func(a *AuditLog) {
					a.opener = func(name string, flag int, perm os.FileMode) (*os.File, error) {
						if broken.Load() {
							return nil, errTest
						}
						return os.OpenFile(name, flag, perm)
					}
				}
				var signed atomic.Int32
				s := Settings{MaxBytes: DefaultAuditBytes, MaxFiles: 64, Signer: func([]byte) (string, []byte, error) {
					signed.Add(1)
					return "key", []byte("signature"), nil
				}}
				mend := func() { makeFolder(t, dir) }
				var a *AuditLog
				switch name {
				case "missing folder":
					a = openTest(t, path, s, prepare, false)
				case "file that does not open":
					makeFolder(t, dir)
					broken.Store(true)
					mend = func() { broken.Store(false) }
					a = openTest(t, path, s, prepare, false)
				default:
					a = OpenLater(path, errTest, s)
				}
				defer finish(t, a)
				a.Record(Event{Kind: RequestRejected})
				a.Summarise("overload", "192.0.2.1")
				if err := admit(t, a); !errors.Is(err, errAuditFailed) || errors.Is(err, ErrTimedOut) {
					t.Errorf("an admission without a log ended with %v, want a refusal at once", err)
				}
				// Past the time of a summary and a checkpoint, which wait too.
				synctest.Sleep(SummaryInterval + spaceRetry/2)
				if !a.Failed() || a.OpenErr() == nil || signed.Load() != 0 {
					t.Errorf("before anything changed the log is open (%v) or signed %d times", a.OpenErr(), signed.Load())
				}
				a.Record(Event{Kind: RequestPreflight})
				mend()
				synctest.Sleep(spaceRetry/2 - 1)
				if !a.Failed() {
					t.Error("the log opened between two attempts")
				}
				synctest.Sleep(1)
				if err := a.OpenErr(); a.Failed() || err != nil {
					t.Errorf("the log is not open after the next attempt: %v", err)
				}
				if err := admit(t, a); err != nil {
					t.Error(err)
				}
				shut(t, a)
				if got, want := kinds(records(t, a.path)), []string{RequestRejected, RequestPreflight, RequestAdmitted, summaryKind, KindCheckpoint}; !slices.Equal(got, want) {
					t.Errorf("the log holds %v, want %v", got, want)
				}
			})
		})
	}
}

// An attempt takes longer than the pause, which starts only when it has returned.
func TestAttemptsDoNotOverlap(t *testing.T) {
	t.Parallel()
	const lasts = 1200 * time.Millisecond
	for name, down := range map[string]bool{"opening": false, "down with traffic": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var broken atomic.Bool
				broken.Store(!down)
				var mu sync.Mutex
				var starts []time.Time // guarded by mu
				// Each batch gets a file of its own, so the open of the next one fails.
				a := openTest(t, filepath.Join(t.TempDir(), "audit.log"), Settings{MaxBytes: 1, MaxFiles: 64}, func(a *AuditLog) {
					a.opener = func(name string, flag int, perm os.FileMode) (*os.File, error) {
						if !broken.Load() {
							return os.OpenFile(name, flag, perm)
						}
						mu.Lock()
						starts = append(starts, time.Now())
						mu.Unlock()
						<-time.After(lasts)
						return nil, errTest
					}
				}, down)
				defer finish(t, a)
				defer broken.Store(false)
				if down {
					if err := admit(t, a); err != nil {
						t.Fatal(err)
					}
					// Between two looks of the writer's timer.
					synctest.Sleep(300 * time.Millisecond)
					broken.Store(true)
				}
				for range 100 {
					a.Record(Event{Kind: RequestRejected})
					synctest.Sleep(100 * time.Millisecond)
				}
				mu.Lock()
				defer mu.Unlock()
				if down {
					// The rotation that failed; its replacement begins at once.
					starts = starts[1:]
				}
				if len(starts) < 4 {
					t.Fatalf("%d attempts in 10 s", len(starts))
				}
				for i, start := range starts[1:] {
					if gap := start.Sub(starts[i]); gap != lasts+spaceRetry {
						t.Errorf("attempt %d started %v after the one before it, want %v", i+1, gap, lasts+spaceRetry)
					}
				}
			})
		})
	}
}

func TestLaterOwnerIsAConflict(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "log")
		path := filepath.Join(dir, "audit.log")
		a := openTest(t, path, Settings{}, nil, false)
		defer finish(t, a)
		a.Record(Event{Kind: RequestRejected})
		makeFolder(t, dir)
		other, err := securitylog.Own(path)
		if err != nil {
			t.Fatal(err)
		}
		seedEvents(t, path, Event{Kind: RequestAdmitted, Time: time.Now().UTC()})
		theirs := readBytes(t, path)
		synctest.Sleep(3 * spaceRetry)
		if state := a.currentHealth(); state != healthConflict || !a.Failed() || !errors.Is(a.OpenErr(), securitylog.ErrHeld) {
			t.Errorf("state %d for %v, want a conflict with the other owner", state, a.OpenErr())
		}
		if err := admit(t, a); !errors.Is(err, errAuditFailed) || errors.Is(err, ErrTimedOut) {
			t.Errorf("an admission beside another owner ended with %v, want a refusal at once", err)
		}
		if got := readBytes(t, path); !bytes.Equal(got, theirs) {
			t.Errorf("the other owner's file holds %q", got)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 2 {
			t.Errorf("the other owner's folder holds %v (%v), want its file and its lock", entries, err)
		}
		if err := other.Close(); err != nil {
			t.Fatal(err)
		}
		synctest.Sleep(spaceRetry)
		if a.Failed() {
			t.Errorf("the log is not open without the other owner: %v", a.OpenErr())
		}
		shut(t, a)
		if got, want := kinds(records(t, path)), []string{RequestAdmitted, RequestRejected}; !slices.Equal(got, want) {
			t.Errorf("the log holds %v, want %v", got, want)
		}
	})
}

// A later version's log takes the place of the missing one: no attempt goes on in it.
func TestLaterNewerSchemaRefuses(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "log")
		path := filepath.Join(dir, "audit.log")
		a := openTest(t, path, Settings{}, nil, false)
		makeFolder(t, dir)
		seedEvents(t, path, Event{Schema: EventSchema + 1, Kind: RequestAdmitted, Time: time.Now().UTC()})
		before := readBytes(t, path)
		select {
		case <-a.Refused():
			t.Fatal("refused before an attempt read the log")
		default:
		}
		synctest.Sleep(3 * spaceRetry)
		select {
		case <-a.Refused():
		default:
			t.Error("the refusal is not published")
		}
		if err := a.OpenErr(); !errors.As(err, new(*SchemaError)) || !Fatal(err) || a.currentHealth() != healthFailed {
			t.Errorf("state %d for %v, want a refusal of the schema", a.currentHealth(), err)
		}
		if err := a.Close(context.Background()); !errors.As(err, new(*SchemaError)) {
			t.Errorf("the stop ended with %v, want the refusal", err)
		}
		if got := readBytes(t, path); !bytes.Equal(got, before) {
			t.Errorf("the refused log holds %q", got)
		}
	})
}

// The names are checked before anything is made, at each attempt. An error of the disk
// proves no name wrong.
func TestRefusedPathMakesNoLock(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.log")
		var answer atomic.Pointer[error]
		answer.Store(new(error(&fs.PathError{Op: "lstat", Path: path, Err: fs.ErrPermission})))
		check := func() error { return *answer.Load() }
		empty := func(when string) {
			t.Helper()
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Errorf("%s the folder holds %v (%v), want nothing", when, entries, err)
			}
		}
		a := openTest(t, path, Settings{CheckPath: check}, nil, false)
		defer finish(t, a)
		synctest.Sleep(2 * spaceRetry)
		if state := a.currentHealth(); state != healthOpening {
			t.Errorf("state %d after an error of the disk, want a log that waits", state)
		}
		empty("after an error of the disk")
		answer.Store(new(errTest))
		synctest.Sleep(spaceRetry)
		if err := a.OpenErr(); a.currentHealth() != healthFailed || !errors.Is(err, errTest) || !Fatal(err) {
			t.Errorf("state %d for %v, want a refusal of the name", a.currentHealth(), err)
		}
		empty("after a refused name")
	})
}
