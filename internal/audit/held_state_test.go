// A log that lost its folder or lock: the state that comes back after the loss, what it
// answers at once, and what its summary and its stop count.

package audit

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestLossKeepsTheStateBefore(t *testing.T) {
	t.Parallel()
	down := func(a *AuditLog) error {
		a.replaced = time.Now() // the test replaces the file
		return a.failWrite(syscall.EIO, reasonSync)
	}
	noSpace := func(a *AuditLog) error { return a.enterNoSpace(diskFullError()) }
	full := func(a *AuditLog) error {
		a.markFull(errFull)
		return errStorageFull
	}
	owing := func(state logHealth) func(*AuditLog) error {
		return func(a *AuditLog) error {
			a.health.Store(int32(state))
			a.startup = []*auditEntry{recoveryEntry(a, RequestUnknown, "")}
			return errDown
		}
	}
	look := func(a *AuditLog) error {
		a.retryHealth()
		if a.currentHealth() == healthLost {
			return a.missing
		}
		return nil
	}
	flush := func(a *AuditLog) error { return a.flushStartup(startupBatch) }
	archiver := func(kind string) func(*AuditLog) error {
		return func(a *AuditLog) error { return a.writeMaintenance(recoveryEntry(a, kind, "older.log")) }
	}
	for name, tc := range map[string]struct {
		prepare func(*AuditLog) error // the refusal that a batch gets from then on
		before  logHealth
		meet    func(*AuditLog) error // the writer's step that meets the loss
	}{
		"down":     {down, healthDown, look},
		"no space": {noSpace, healthNoSpace, look},
		"full":     {full, healthFull, look},
		"batch while full": {full, healthFull, func(a *AuditLog) error {
			return a.write([]*auditEntry{recoveryEntry(a, RequestRejected, "")}, countedBatch)
		}},
		"replacement":          {down, healthDown, func(a *AuditLog) error { a.replace(); return a.missing }},
		"rotation while full":  {full, healthFull, (*AuditLog).closeFull},
		"receipt while full":   {full, healthFull, archiver(KindArchived)},
		"eviction while down":  {down, healthDown, archiver(KindEvicted)},
		"eviction in no space": {noSpace, healthNoSpace, archiver(KindEvicted)},
		"record in the reserve": {noSpace, healthNoSpace, func(a *AuditLog) error {
			return a.writeReserved([]*auditEntry{recoveryEntry(a, KindEvicted, "")}, internalBatch)
		}},
		"owed at the opening":      {owing(healthOpening), healthWriting, flush},
		"owed after a replacement": {owing(healthDown), healthWriting, flush},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := unrun(t)
			recoverySeed(t, a)
			if err := tc.prepare(a); !refusal(err) {
				t.Fatal(err)
			}
			letGo(t, a)
			if err := tc.meet(a); !errors.Is(err, errIdentity) {
				t.Errorf("the step without the lock: %v, want the loss", err)
			}
			if a.currentHealth() != healthLost || a.before != tc.before || a.Lost() != 0 {
				t.Errorf("state %d with %d before it and %d records lost, want %d with %d and none", a.currentHealth(), a.before, a.Lost(), healthLost, tc.before)
			}
			if err := look(a); !errors.Is(err, errIdentity) {
				t.Errorf("a look without the lock: %v, want the loss", err)
			}
			ownAgain(t, a)
			for _, kind := range []string{KindArchived, KindEvicted} {
				if err := archiver(kind)(a); !errors.Is(err, errIdentity) {
					t.Errorf("a record before the log looked for its lock: %v, want the loss", err)
				}
			}
			if err := look(a); err != nil || a.Failed() || len(a.startup) != 0 {
				t.Errorf("state %d (%v) with the lock and %d records owed, want a log that writes", a.currentHealth(), err, len(a.startup))
			}
			var unknown int
			for _, e := range records(t, a.path) {
				if e.Kind == RequestUnknown {
					unknown++
				}
			}
			if owed := name == "owed at the opening" || name == "owed after a replacement"; (unknown == 1) != owed || len(rotated(t, a.path)) != 0 && owed {
				t.Errorf("%d owed records in the log with the files %v before it", unknown, rotated(t, a.path))
			}
		})
	}
}

// The counts of the refusals wait for the log like the records of its queue.
func TestLostLogKeepsItsSummary(t *testing.T) {
	t.Parallel()
	a := unrun(t)
	a.Summarise("overload", "192.0.2.1")
	letGo(t, a)
	a.writeSummary()
	if a.summary.waiting() != 1 || a.Lost() != 0 {
		t.Errorf("%d refusals wait and %d are lost, want 1 and 0", a.summary.waiting(), a.Lost())
	}
	ownAgain(t, a)
	a.retryHealth()
	a.writeSummary()
	if got := records(t, a.path); len(got) != 1 || got[0].Kind != summaryKind || got[0].Counts["overload"] != 1 {
		t.Errorf("the log holds %+v, want the summary", got)
	}
}

// The loss can also come once the summary has left the counts: its reasons and addresses
// wait all the same, before those that are counted meanwhile.
func TestLossMidwayKeepsTheSummary(t *testing.T) {
	t.Parallel()
	a := unrun(t)
	recoverySeed(t, a)
	a.maxBytes = 1
	a.opener = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		letGo(t, a)
		return os.OpenFile(name, flag, perm)
	}
	a.Summarise("overload", "192.0.2.1")
	a.writeSummary()
	a.Summarise("method", "192.0.2.2")
	a.writeSummary()
	if a.currentHealth() != healthLost || a.summary.waiting() != 2 || a.Lost() != 0 {
		t.Errorf("state %d, %d refusals wait and %d are lost, want %d, 2 and 0", a.currentHealth(), a.summary.waiting(), a.Lost(), healthLost)
	}
	a.maxBytes, a.opener = DefaultAuditBytes, os.OpenFile
	ownAgain(t, a)
	a.retryHealth()
	a.writeSummary()
	var got []string
	for _, e := range records(t, a.path) {
		if e.Kind == summaryKind && len(e.Counts) == 1 && len(e.Addresses) == 1 {
			got = append(got, slices.Collect(maps.Keys(e.Counts))[0], e.Addresses[0].Address)
		}
	}
	if want := []string{"overload", "192.0.2.1", "method", "192.0.2.2"}; !slices.Equal(got, want) || a.summary.waiting() != 0 || a.Lost() != 0 {
		t.Errorf("the summaries hold %v with %d waiting and %d lost, want %v", got, a.summary.waiting(), a.Lost(), want)
	}
}

// The archiver acts on the answer to its record, so no later write may save it: the file
// stays, and a stop does not wait for the lock.
func TestReceiptIsNeverHeld(t *testing.T) {
	t.Parallel()
	for name, send := range map[string]func(*archiver, securitylog.File) error{
		"eviction": func(r *archiver, f securitylog.File) error {
			return r.evict(securitylog.Eviction{File: f, Reason: evictLog})
		},
		"receipt": func(r *archiver, f securitylog.File) error {
			return r.record(Event{Kind: KindArchived, File: f.Name})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				busy, entered := make(chan struct{}), make(chan struct{})
				a := openTest(t, filepath.Join(t.TempDir(), "audit.log"), Settings{MaxBytes: 1, MaxFiles: 8}, func(a *AuditLog) {
					a.opener = func(name string, flag int, perm os.FileMode) (*os.File, error) {
						if flag&os.O_EXCL != 0 {
							close(entered)
							<-busy
						}
						return os.OpenFile(name, flag, perm)
					}
				}, true)
				if err := admit(t, a); err != nil {
					t.Fatal(err)
				}
				source := securitylog.RotatedName(a.path, time.Now().Add(-time.Hour))
				saveRotated(t, source, []byte("{}\n"))
				r := newArchiver(a, Storage{})
				defer r.cancel()
				// The writer waits in a rotation when the archiver's record comes.
				a.Record(Event{Kind: RequestRejected})
				<-entered
				answered := make(chan error, 1)
				go func() {
					answered <- send(r, securitylog.File{Name: filepath.Base(source), Dir: filepath.Dir(source), Bytes: 3})
				}()
				synctest.Wait()
				letGo(t, a)
				close(busy)
				select {
				case err := <-answered:
					if !errors.Is(err, errIdentity) {
						t.Errorf("the archiver's record without the lock: %v", err)
					}
				case <-time.After(AuditDrainWait):
					t.Error("the archiver has no answer")
				}
				started := time.Now()
				err := a.Close(context.Background())
				var end *Incomplete
				if !errors.As(err, &end) || !errors.Is(err, errIdentity) || end.Accepted != 1 || end.Archiving || time.Since(started) != 0 {
					t.Errorf("the stop after %v: %v, want one at once with the record of the queue left", time.Since(started), err)
				}
				if _, err := os.Stat(source); err != nil {
					t.Errorf("the file, which the next owner has now: %v", err)
				}
			})
		})
	}
}

func TestHeldBatchCountsOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := openTest(t, filepath.Join(t.TempDir(), "audit.log"), Settings{}, nil, true)
		letGo(t, a)
		a.Record(Event{Kind: RequestRejected})
		synctest.Wait()
		if state := a.currentHealth(); state != healthLost {
			t.Errorf("state %d after a write without the lock, want %d", state, healthLost)
		}
		for range 2 {
			a.Record(Event{Kind: RequestRejected})
		}
		a.Summarise("overload", "192.0.2.1")
		err := a.Close(context.Background())
		var end *Incomplete
		if !errors.As(err, &end) || end.Steps[0].Step != StepRecords || !errors.Is(end.Steps[0].Err, errIdentity) {
			t.Fatalf("the stop: %v, want the lost lock as its cause", err)
		}
		if end.Accepted != 3 || end.Counted != 1 || len(end.Refused) != 0 {
			t.Errorf("the stop: %v, want 3 records and 1 refusal not saved", err)
		}
		if got := readBytes(t, a.path); len(got) != 0 {
			t.Errorf("the file, which the next owner has now, holds %q", got)
		}
	})
}
