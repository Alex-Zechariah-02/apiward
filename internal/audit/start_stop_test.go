// The stop of a log that is not open yet, its readers meanwhile, and the records that
// the start owes before the first request.

package audit

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// The administrator's reads and the stop meet a log whose attempt still runs. An
// archiver that started after the stop had begun would have nobody to end it. On the
// real clock, since a worker left behind would keep a fake one running.
func TestReadersBeforeTheOpening(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	dir, away := filepath.Join(parent, "log"), filepath.Join(parent, "away")
	makeFolder(t, away)
	named := time.Now().UTC().Add(time.Hour)
	seedEvents(t, securitylog.RotatedName(filepath.Join(away, "audit.log"), named), Event{Kind: RequestAdmitted, Time: time.Now().UTC()})
	entered, held := make(chan struct{}), make(chan struct{})
	a := openTest(t, filepath.Join(dir, "audit.log"), Settings{Storage: Storage{Archive: filepath.Join(parent, "archive")}}, func(a *AuditLog) {
		a.opener = func(name string, flag int, perm os.FileMode) (*os.File, error) {
			close(entered)
			<-held
			return os.OpenFile(name, flag, perm)
		}
	}, false)
	if err := os.Rename(away, dir); err != nil {
		t.Fatal(err)
	}
	a.Record(Event{Kind: RequestRejected})
	read := func() {
		if err := a.Snapshot(t.Context(), func(Snapshot) error { return errTest }); !errors.Is(err, errNotOpen) {
			t.Fatalf("a snapshot before the log is open: %v, want %v", err, errNotOpen)
		}
		files := a.Opener()
		for _, f := range []securitylog.File{{Name: "old", Archived: true}, {Name: filepath.Base(securitylog.RotatedName(a.Path(), named)), Dir: dir}} {
			if _, err := files.Open(f); !errors.Is(err, errNotOpen) {
				t.Fatalf("%s before the log is open: %v, want %v", f.Name, err, errNotOpen)
			}
			if _, err := files.describe(t.Context(), f); !errors.Is(err, errNotOpen) {
				t.Fatalf("the size of %s before the log is open: %v, want %v", f.Name, err, errNotOpen)
			}
		}
		_, archive := a.Archive()
		if used, _, _, _ := a.Usage(); archive || a.ArchivePath() != "" || used != 0 || filepath.Base(a.Path()) != "audit.log" || !a.Failed() {
			t.Fatalf("before the log is open: archive %t in %q, %d bytes used at %q", archive, a.ArchivePath(), used, a.Path())
		}
	}
	for limit, waiting := time.Now().Add(10*time.Second), true; waiting; {
		read()
		select {
		case <-entered:
			waiting = false
		default:
			if time.Now().After(limit) {
				t.Fatal("no second attempt within 10 s")
			}
			runtime.Gosched()
		}
	}
	a.Drain(time.Now().Add(time.Minute))
	var left *Incomplete
	waitFor(t, time.Now().Add(10*time.Second), "the stop to wait for the writer", func() bool {
		return errors.As(a.Ended(), &left) && left.Steps[0].Step == StepRecords
	})
	read()
	if left.Archiving || left.Accepted != 1 || !errors.Is(left, fs.ErrNotExist) {
		t.Errorf("the stop during an attempt: %v, want one record and the cause of the attempt before", left)
	}
	var marks sync.WaitGroup
	marks.Go(func() {
		for !a.Closed() {
			_ = a.Mark()
			runtime.Gosched()
		}
	})
	close(held)
	shut(t, a)
	marks.Wait()
	if _, r := a.view(); r != nil {
		t.Error("an archiver started after the stop had begun")
	}
	if !a.Mark().Equal(nameTime(named)) {
		t.Errorf("the mark is %v, want the newest name %v", a.Mark(), nameTime(named))
	}
	if got, want := kinds(records(t, a.path)), []string{KindRotated, RequestRejected}; !slices.Equal(got, want) {
		t.Errorf("the log holds %v, want %v", got, want)
	}
}

// Another program's file at the active path is not what the log's synced end is about.
func TestSnapshotRefusesAForeignFile(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	recoverySeed(t, a)
	other := filepath.Join(filepath.Dir(a.path), "other")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(other)
	if err != nil {
		t.Fatal(err)
	}
	a.lister = listEnds
	read := func() (called bool, err error) {
		err = a.Snapshot(t.Context(), func(s Snapshot) error {
			called = true
			return s.Active.Close()
		})
		return called, err
	}
	if called, err := read(); !called || err != nil {
		t.Fatalf("a snapshot of the log's own file: read %t, %v", called, err)
	}
	// Windows keeps an open file at its path, so the log's note of its file changes instead.
	a.activeInfo = info
	if called, err := read(); called || err == nil {
		t.Errorf("a snapshot of another file: read %t, %v, want an error", called, err)
	}
}

// The gateway hands its records over before the log opens. The first sync fails, and so
// does the first try to replace the file.
func TestStartupRecordsComeFirst(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "log")
		var opens, syncs atomic.Int32
		a := openTest(t, filepath.Join(dir, "audit.log"), Settings{}, func(a *AuditLog) {
			a.opener = func(name string, flag int, perm os.FileMode) (*os.File, error) {
				if opens.Add(1) == 2 {
					return nil, errTest
				}
				return os.OpenFile(name, flag, perm)
			}
			a.syncer = func(*os.File) error {
				syncs.Add(1)
				return errTest
			}
		}, false)
		defer finish(t, a)
		handed := time.Now()
		saved := a.RecordStartup(Event{Kind: "gateway.started"}, Event{Kind: "gateway.key"})
		makeFolder(t, dir)
		waiting := func(when string) {
			t.Helper()
			select {
			case <-saved:
				t.Errorf("%s the records of the start count as saved", when)
			default:
			}
			if !a.Failed() {
				t.Errorf("%s the log counts as open", when)
			}
		}
		waiting("before the opening")
		synctest.Sleep(spaceRetry)
		if opens.Load() != 2 || syncs.Load() != 1 || a.OpenErr() != nil {
			t.Fatalf("%d opens and %d syncs (%v), want a failed sync and a failed replacement", opens.Load(), syncs.Load(), a.OpenErr())
		}
		waiting("in a file in doubt")
		synctest.Sleep(spaceRetry)
		<-saved
		if err := admit(t, a); a.Failed() || err != nil {
			t.Errorf("an admission after the records of the start: %v", err)
		}
		shut(t, a)
		got := records(t, a.path)
		if want := []string{KindRecovered, "gateway.started", "gateway.key", RequestAdmitted}; !slices.Equal(kinds(got), want) {
			t.Fatalf("the log holds %v, want %v", kinds(got), want)
		}
		if first, second := got[1].Time, got[2].Time; !first.Equal(handed) || !second.Equal(handed) {
			t.Errorf("the records of the start have the times %v and %v, want %v", first, second, handed)
		}
	})
}

// The records of the start pass the queue of a log that is open, also when the writer
// takes the queue first.
func TestStartupRecordsPassTheQueue(t *testing.T) {
	t.Parallel()
	for first, want := range map[string][]string{"call": {"gateway.started"}, "queue": {"gateway.started", RequestRejected}} {
		t.Run(first, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a, release := heldAudit(t)
				started := time.Now()
				saved := a.RecordStartup(Event{Kind: "gateway.started"})
				if !a.Failed() {
					t.Error("the log counts as open before the records of the start are saved")
				}
				if first == "queue" {
					<-a.opening.wake
					a.Record(Event{Kind: RequestRejected})
				}
				release()
				<-saved
				if waited := time.Since(started); waited != 0 || a.Failed() {
					t.Errorf("after %v the log is unavailable: %t, want an open log at once", waited, a.Failed())
				}
				shut(t, a)
				if got := kinds(records(t, a.path)); !slices.Equal(got, want) {
					t.Errorf("the log holds %v, want %v", got, want)
				}
			})
		})
	}
}

// Room came between the try to save the records of the start and the end of a full log.
func TestOwedRecordsAreSavedWithoutARequest(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	a.startup = []*auditEntry{recoveryEntry(a, RequestUnknown, "")}
	a.owe()
	if !a.Failed() {
		t.Error("the log counts as open while it owes a record")
	}
	a.retryHealth()
	if got := kinds(records(t, a.path)); a.Failed() || !slices.Equal(got, []string{RequestUnknown}) {
		t.Errorf("unavailable %t with %v in the log, want the owed record", a.Failed(), got)
	}
	// Handed over after the writer's last look: no end is clean without them.
	a.RecordStartup(Event{Kind: "gateway.started"})
	if err := a.unsettled(); !errors.Is(err, errUnsaved) {
		t.Errorf("the end of a log that owes a record: %v, want %v", err, errUnsaved)
	}
}

func TestStopOfAnUnopenedLogCountsOnce(t *testing.T) {
	t.Parallel()
	a := openTest(t, filepath.Join(t.TempDir(), "log", "audit.log"), Settings{}, nil, false)
	for range 3 {
		a.Record(Event{Kind: RequestRejected})
	}
	a.Summarise("overload", "192.0.2.1")
	a.RecordStartup(Event{Kind: "gateway.started"}, Event{Kind: "gateway.key"})
	first := a.OpenErr()
	err := a.Close(context.Background())
	var end *Incomplete
	if !errors.As(err, &end) || len(end.Steps) != 1 || end.Steps[0].Step != StepOpen || !errors.Is(err, first) || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the stop: %v, want only the missing folder", err)
	}
	if end.Accepted != 3 || end.Startup != 2 || end.Counted != 1 || len(end.Refused) != 0 {
		t.Errorf("the stop: %v, want 3 records, 1 refusal and 2 startup records not saved", err)
	}
}

// The folder comes back just before the stop, whose attempt does not wait for its turn.
func TestStopSavesTheQueueOfALogThatCanOpen(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "log")
		a := openTest(t, filepath.Join(dir, "audit.log"), Settings{Storage: Storage{Archive: filepath.Join(dir, "archive")}}, nil, false)
		a.Record(Event{Kind: RequestRejected})
		a.RecordStartup(Event{Kind: "gateway.started"})
		makeFolder(t, dir)
		stopped := time.Now()
		shut(t, a)
		if took := time.Since(stopped); took != 0 {
			t.Errorf("the stop waited %v for its attempt", took)
		}
		if got, want := kinds(records(t, a.path)), []string{"gateway.started", RequestRejected}; !slices.Equal(got, want) {
			t.Errorf("the log holds %v, want %v", got, want)
		}
	})
}
