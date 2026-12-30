//go:build !windows

// The folder or the lock file of a running log goes away and comes back. Windows moves
// neither while the log has them open.

package audit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// swapped puts an empty folder in the place of dir. The result puts dir back, and fails
// the test when the log left something in the other folder.
func swapped(t *testing.T, dir string) (back func()) {
	t.Helper()
	if err := errors.Join(os.Rename(dir, dir+".old"), os.Mkdir(dir, 0o700)); err != nil {
		t.Error(err)
	}
	return func() {
		t.Helper()
		if err := errors.Join(os.Remove(dir), os.Rename(dir+".old", dir)); err != nil {
			t.Error(err)
		}
	}
}

// unlocked moves the lock file of the log at path away. The result puts it back.
func unlocked(t *testing.T, path string) (back func()) {
	t.Helper()
	if err := os.Rename(path+".lock", path+".away"); err != nil {
		t.Error(err)
	}
	return func() {
		t.Helper()
		if err := os.Rename(path+".away", path+".lock"); err != nil {
			t.Error(err)
		}
	}
}

// narrow is the size of a file that takes a record with two long paths, or a record of a
// recovery and one with one of them.
const narrow = 1200

var long = strings.Repeat("p", MaxLoggedPath)

func send(t *testing.T, a *AuditLog, e Event) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), patience)
	defer cancel()
	e.Kind = RequestAdmitted
	return a.Commit(ctx, e)
}

func TestLostFolderKeepsItsRecords(t *testing.T) {
	t.Parallel()
	for name, lose := range map[string]func(t *testing.T, dir, path string) func(){
		"folder": func(t *testing.T, dir, _ string) func() { return swapped(t, dir) },
		"lock":   func(t *testing.T, _, path string) func() { return unlocked(t, path) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "log")
				makeFolder(t, dir)
				path := filepath.Join(dir, "audit.log")
				a := openTest(t, path, Settings{}, nil, true)
				defer finish(t, a)
				if err := send(t, a, Event{RequestID: "saved"}); err != nil {
					t.Fatal(err)
				}
				// Between two looks of the writer's timer.
				synctest.Sleep(300 * time.Millisecond)
				back := lose(t, dir, path)
				if err := send(t, a, Event{RequestID: "held"}); !errors.Is(err, ErrTaken) {
					t.Errorf("the admission that the writer holds: %v, want %v", err, ErrTaken)
				}
				if err := send(t, a, Event{RequestID: "refused"}); !errors.Is(err, errAuditFailed) || errors.Is(err, ErrTimedOut) {
					t.Errorf("an admission without the folder: %v, want a refusal at once", err)
				}
				a.Record(Event{Kind: RequestRejected, RequestID: "queued"})
				synctest.Sleep(spaceRetry)
				back()
				synctest.Sleep(spaceRetry/2 - 1)
				if !a.Failed() {
					t.Error("the log went on between two attempts")
				}
				synctest.Sleep(1)
				if a.Failed() {
					t.Errorf("state %d after the next attempt, want a log that writes", a.currentHealth())
				}
				if err := send(t, a, Event{RequestID: "later"}); err != nil {
					t.Error(err)
				}
				shut(t, a)
				if got, want := ids(records(t, path)), []string{"saved", "held", "queued", "later"}; !slices.Equal(got, want) {
					t.Errorf("the log holds %v, want %v", got, want)
				}
			})
		})
	}
}

// The folder that a rotation lists is another one: missing, or so full that the log
// would refuse.
func TestLossBeforeARotation(t *testing.T) {
	t.Parallel()
	for name, prepare := range map[string]func(t *testing.T, dir, path string) (back func()){
		"missing": func(t *testing.T, dir, _ string) func() {
			if err := os.Rename(dir, dir+".old"); err != nil {
				t.Error(err)
			}
			return func() {
				if err := os.Rename(dir+".old", dir); err != nil {
					t.Error(err)
				}
			}
		},
		"full": func(t *testing.T, dir, path string) func() {
			back := swapped(t, dir)
			other := securitylog.RotatedName(path, time.Now())
			saveRotated(t, other, make([]byte, narrow))
			return func() {
				if err := os.Remove(other); err != nil {
					t.Error(err)
				}
				back()
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "log")
				makeFolder(t, dir)
				path := filepath.Join(dir, "audit.log")
				a := openTest(t, path, Settings{MaxBytes: narrow, MaxFiles: 2}, nil, true)
				defer finish(t, a)
				if err := send(t, a, Event{RequestID: "saved", Path: long, ForwardedPath: long}); err != nil {
					t.Fatal(err)
				}
				back := prepare(t, dir, path)
				a.Record(Event{Kind: RequestRejected, RequestID: "held", Path: long})
				synctest.Wait()
				if a.currentHealth() != healthLost || a.Lost() != 0 {
					t.Errorf("state %d with %d records lost, want %d and none", a.currentHealth(), a.Lost(), healthLost)
				}
				back()
				synctest.Sleep(spaceRetry)
				shut(t, a)
				files := rotated(t, path)
				if len(files) != 1 {
					t.Fatalf("the rotated files are %v, want one", files)
				}
				if got := records(t, path); !slices.Equal(kinds(got), []string{KindRotated, RequestRejected}) || got[1].RequestID != "held" {
					t.Errorf("the next file holds %+v, want an ordinary rotation and the held record", got)
				}
			})
		})
	}
}

// The lock goes after the rename of a rotation: the log has no file to go on in.
func TestIdentityLostInARotation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.log")
		var back func()
		a := openTest(t, path, Settings{MaxBytes: narrow, MaxFiles: 8}, func(a *AuditLog) {
			a.opener = func(name string, flag int, perm os.FileMode) (*os.File, error) {
				if flag&os.O_EXCL == 0 || back != nil {
					return os.OpenFile(name, flag, perm)
				}
				back = unlocked(t, path)
				return nil, errTest
			}
		}, true)
		defer finish(t, a)
		if err := send(t, a, Event{RequestID: "saved", Path: long, ForwardedPath: long}); err != nil {
			t.Fatal(err)
		}
		end := a.snapshot().active
		if err := send(t, a, Event{RequestID: "held", Path: long}); !errors.Is(err, ErrTaken) {
			t.Errorf("the admission that the writer holds: %v, want %v", err, ErrTaken)
		}
		synctest.Sleep(3 * spaceRetry)
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) || a.currentHealth() != healthLost {
			t.Errorf("state %d and a file at the path (%v), want neither a change nor a file without the lock", a.currentHealth(), err)
		}
		back()
		synctest.Sleep(spaceRetry)
		if a.Failed() {
			t.Errorf("state %d with the lock, want a log that writes", a.currentHealth())
		}
		files, got := rotated(t, path), records(t, path)
		shut(t, a)
		if len(files) != 1 || !slices.Equal(kinds(got), []string{KindRecovered, RequestAdmitted}) {
			t.Fatalf("the replacement of %v holds %v", files, kinds(got))
		}
		if first := got[0]; first.File != filepath.Base(files[0]) || first.Reason != reasonRotation || first.Offset != end || first.Lost != 0 || got[1].RequestID != "held" {
			t.Errorf("the replacement holds %+v, want the end %d of the file before it and the held record", got, end)
		}
	})
}

// The lock goes while a later attempt opens the file: the log waits for it as it does
// after the opening, and touches no file meanwhile. What the attempt finds then refuses
// nothing for good.
func TestIdentityLostInTheOpening(t *testing.T) {
	t.Parallel()
	for name, found := range map[string]error{"nothing": nil, "an unsafe file": fmt.Errorf("test: %w", securitylog.ErrUnsafe)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "audit.log")
				var opens atomic.Int32
				var back func()
				a := openTest(t, path, Settings{}, func(a *AuditLog) {
					a.opener = func(name string, flag int, perm os.FileMode) (*os.File, error) {
						switch opens.Add(1) {
						case 1:
							return nil, errTest
						case 2:
							back = unlocked(t, path)
							if found != nil {
								return nil, found
							}
						}
						return os.OpenFile(name, flag, perm)
					}
				}, false)
				defer finish(t, a)
				a.Record(Event{Kind: RequestRejected, RequestID: "queued"})
				synctest.Sleep(4 * spaceRetry)
				if n, state := opens.Load(), a.currentHealth(); n != 2 || state != healthLost || !errors.Is(a.OpenErr(), errIdentity) {
					t.Errorf("state %d (%v) after %d opens, want %d after 2", state, a.OpenErr(), n, healthLost)
				}
				back()
				synctest.Sleep(spaceRetry)
				if err := a.OpenErr(); a.Failed() || err != nil {
					t.Errorf("the log is not open with its lock: %v", err)
				}
				shut(t, a)
				if got, want := ids(records(t, path)), []string{"queued"}; !slices.Equal(got, want) {
					t.Errorf("the log holds %v, want %v", got, want)
				}
			})
		})
	}
}

// The folder comes back just before the stop, which does not wait for the next look.
func TestStopSavesTheHeldBatch(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.log")
		a := openTest(t, path, Settings{}, nil, true)
		back := unlocked(t, path)
		a.Record(Event{Kind: RequestRejected, RequestID: "held"})
		synctest.Wait()
		a.Record(Event{Kind: RequestRejected, RequestID: "queued"})
		back()
		started := time.Now()
		shut(t, a)
		if took := time.Since(started); took != 0 {
			t.Errorf("the stop waited %v", took)
		}
		if got, want := ids(records(t, path)), []string{"held", "queued"}; !slices.Equal(got, want) {
			t.Errorf("the log holds %v, want %v", got, want)
		}
	})
}
