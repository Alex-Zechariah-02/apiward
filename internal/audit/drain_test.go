// The drain as a whole: what it waits for, what it says while it waits and at its
// end, and that nobody else gets the log before its last worker is gone.

package audit

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// blocked is a log with one of its workers held until free is called.
type blocked struct {
	*AuditLog
	free func()
}

// blockers hold one worker each. The name is the step that then does not end.
func blockers() map[string]func(t *testing.T, path string) blocked {
	settings := Settings{MaxBytes: 64 << 10, MaxFiles: 8, Append: true}
	return map[string]func(t *testing.T, path string) blocked{
		StepProducers: func(t *testing.T, path string) blocked {
			a := OpenAudit(path, settings)
			if !a.Register() {
				t.Fatal("an open log refused a producer")
			}
			return blocked{a, a.Release}
		},
		StepArchiver: func(t *testing.T, path string) blocked {
			s := settings
			s.Archive = filepath.Join(filepath.Dir(path), "archive")
			if err := os.WriteFile(securitylog.RotatedName(path, time.Now().Add(-time.Minute)), []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			a := newLog(path, s)
			a.removal.Lock() // holds the deletion of the archived file back
			a.start(s, nil)
			waitFor(t, time.Now().Add(20*time.Second), "the receipt", func() bool {
				return strings.Contains(readText(t, path), KindArchived)
			})
			return blocked{a, a.removal.Unlock}
		},
		StepClosing: func(t *testing.T, path string) blocked {
			free := make(chan struct{})
			s := settings
			s.Signer = func([]byte) (string, []byte, error) {
				<-free
				return "key", []byte("signature"), nil
			}
			return blocked{OpenAudit(path, s), func() { close(free) }}
		},
		StepFile: func(t *testing.T, path string) blocked {
			free := make(chan struct{})
			a := newLog(path, settings)
			a.closer = func(file *os.File) error {
				<-free
				return file.Close()
			}
			a.start(settings, nil)
			return blocked{a, func() { close(free) }}
		},
	}
}

// Each worker alone can hold the drain up. A caller still gets its answer when its
// wait ends, which names the step; the lock stays with the worker, however late it
// is; and the missed bound stays an error although every step was done in the end.
func TestDrainNamesTheStepThatBlocks(t *testing.T) {
	t.Parallel()
	for step, block := range blockers() {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "audit.log")
			a := block(t, path)
			const bound = 50 * time.Millisecond
			a.Drain(time.Now().Add(bound))
			ctx, cancel := context.WithTimeout(t.Context(), 4*bound)
			defer cancel()
			var early *Incomplete
			if err := a.Close(ctx); !errors.As(err, &early) || len(early.Steps) != 1 || early.Steps[0].Step != step {
				t.Errorf("close beside the held worker: %v, want the step %q", err, step)
			}
			if early.Producers != uint64(boolCount(step == StepProducers)) || early.Archiving != (step == StepArchiver) {
				t.Errorf("%d producers and archiving %t beside %q", early.Producers, early.Archiving, step)
			}
			if other, err := securitylog.Own(path); !errors.Is(err, securitylog.ErrHeld) {
				t.Errorf("a second owner beside the held worker: %v, want %v", err, securitylog.ErrHeld)
				if err == nil {
					t.Error(other.Close())
				}
			}
			a.free()
			<-a.drain.ended
			final := a.Close(t.Context())
			if !errors.Is(final, errLate) || !errors.Is(final, ErrIncomplete) {
				t.Errorf("the result after the missed bound: %v, want %v", final, errLate)
			}
			if again := a.Close(t.Context()); again == nil || again.Error() != final.Error() {
				t.Errorf("a later close: %v, want %v", again, final)
			}
			// Only the file's close comes after the closing batch.
			if marked(t, path) != (step == StepFile) {
				t.Errorf("audit.closed %t with %q past the bound", marked(t, path), step)
			}
			other, err := securitylog.Own(path)
			if err != nil {
				t.Fatalf("the lock after the last worker: %v", err)
			}
			if err := other.Close(); err != nil {
				t.Error(err)
			}
		})
	}
}

// The closing batch is the signed checkpoint of the records before it, then
// audit.closed, then the chain record; without a signer it has no checkpoint. The
// last summary comes before it, and none is written when nothing was counted.
func TestClosingBatchOrder(t *testing.T) {
	t.Parallel()
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	sign := func(message []byte) (string, []byte, error) { return "key", ed25519.Sign(private, message), nil }
	for name, tc := range map[string]struct {
		signer  Signer
		counted int
		want    []string
	}{
		"signed with refusals": {sign, 2, []string{RequestAdmitted, KindChain, summaryKind, KindChain, KindCheckpoint, KindClosed, KindChain}},
		"unsigned":             {nil, 0, []string{RequestAdmitted, KindChain, KindClosed, KindChain}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "audit.log")
			a := OpenAudit(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true, Signer: tc.signer})
			if err := a.Commit(t.Context(), Event{Kind: RequestAdmitted}); err != nil {
				t.Fatal(err)
			}
			for range tc.counted {
				a.Summarise("not_origin_form", "192.0.2.1")
			}
			shut(t, a)
			events := allRecords(t, path)
			var kinds []string
			for _, e := range events {
				kinds = append(kinds, e.Kind)
				if e.Kind == summaryKind && e.Counts["not_origin_form"] != uint64(tc.counted) {
					t.Errorf("the last summary counts %v, want %d", e.Counts, tc.counted)
				}
			}
			if !slices.Equal(kinds, tc.want) {
				t.Errorf("records %v, want %v", kinds, tc.want)
			}
		})
	}
}

// The bound decides on the first write of the closing batch alone: a write that has
// begun is finished, with its second try after space was freed too.
func TestBoundIsForTheFirstWrite(t *testing.T) {
	t.Parallel()
	a, _ := heldAudit(t)
	a.startBy = time.Now()
	if err := a.persist([]byte("late\n")); !errors.Is(err, errLate) || a.size != 0 {
		t.Fatalf("a first write after the bound: %v, %d bytes", err, a.size)
	}
	const bound = 100 * time.Millisecond
	a.startBy = time.Now().Add(bound)
	first := a.persist([]byte("{}\n"))
	<-time.After(bound)
	if second := a.persist([]byte("{}\n")); first != nil || second != nil {
		t.Errorf("a first write before the bound: %v, the next after it: %v", first, second)
	}
}

// A file that does not close makes the stop incomplete although its closing batch
// is complete, and the lock goes back all the same.
func TestFailedFileCloseIsReported(t *testing.T) {
	t.Parallel()
	a, release := heldAudit(t)
	failure := errors.New("test: close failed")
	a.closer = func(file *os.File) error { return errors.Join(file.Close(), failure) }
	release()
	var incomplete *Incomplete
	if err := a.Close(t.Context()); !errors.Is(err, failure) || !errors.As(err, &incomplete) || len(incomplete.Steps) != 1 || incomplete.Steps[0].Step != StepFile {
		t.Errorf("close: %v, want %v at the step %q", err, failure, StepFile)
	}
	if !marked(t, a.path) {
		t.Error("the closing batch is gone")
	}
}

// The first caller's wait ends while the writer is held; the drain goes on, and
// the caller that waits longer gets its clean result, once and for all.
func TestCallerWaitDoesNotDecideTheResult(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(folder, "audit.log")
		free := make(chan struct{})
		a := OpenAudit(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true,
			Signer: func([]byte) (string, []byte, error) {
				<-free
				return "key", []byte("signature"), nil
			}})
		short, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		patient := make(chan error, 1)
		go func() { patient <- a.Close(t.Context()) }()
		if _, ok := errors.AsType[*Incomplete](a.Close(short)); !ok {
			t.Error("the short wait did not say what is open")
		}
		synctest.Sleep(AuditDrainWait - time.Second - time.Nanosecond)
		close(free)
		if err := <-patient; err != nil {
			t.Errorf("the patient caller: %v", err)
		}
		if err := a.Close(short); err != nil {
			t.Errorf("a call after the end whose wait is over: %v", err)
		}
		if n := strings.Count(readText(t, path), KindClosed); n != 1 {
			t.Errorf("%d closing batches, want 1", n)
		}
	})
}
