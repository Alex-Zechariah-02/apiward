// What a stop must not call clean: a last signature that failed, a record that
// had to be kept and was lost, a full log, and a closing batch that would begin
// after the bound.

package audit

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
)

// marked reports whether the log's active file holds audit.closed.
func marked(t *testing.T, path string) bool {
	t.Helper()
	return strings.Contains(readText(t, path), `"kind":"`+KindClosed+`"`)
}

func TestFailedLastSignatureLeavesNoCleanMarker(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	failure := errors.New("test: no signature")
	a := OpenAudit(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true,
		Signer: func([]byte) (string, []byte, error) { return "", nil, failure }})
	if err := a.Commit(t.Context(), Event{Kind: RequestAdmitted}); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(t.Context()); !errors.Is(err, ErrIncomplete) {
		t.Errorf("close without the last signature: %v, want %v", err, ErrIncomplete)
	}
	if marked(t, path) {
		t.Error("the log ends with audit.closed although its last checkpoint is not signed")
	}
}

// A lost refusal is in the loss count and leaves the stop clean. A lost record of
// any other kind is a gap: the stop says so, and the next start looks for it.
func TestLostRecordDecidesOnTheCleanMarker(t *testing.T) {
	t.Parallel()
	for kind, clean := range map[string]bool{
		RequestRejected: true, RequestPreflight: true, "admin.rejected": true, "admin.denied": true,
		RequestForwarded: false, "admin.read": false, "controller.unavailable": false,
	} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			a, release := heldAudit(t)
			for range RecordRoom(AuditQueueSize) + 1 {
				a.Record(Event{Kind: kind})
			}
			release()
			err := a.Close(t.Context())
			if (err == nil) != clean || marked(t, a.path) != clean {
				t.Errorf("after one lost %s: close %v, audit.closed %t, want a clean stop %t", kind, err, marked(t, a.path), clean)
			}
			if events := fileEvents(t, a.path); lossCounted(events) != 1 {
				t.Errorf("the loss count is %d, want 1", lossCounted(events))
			}
		})
	}
}

// The log is full, though its file still has room for the closing batch.
func TestFullLogDoesNotStopClean(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	a := OpenAudit(path, Settings{MaxBytes: 4 << 10, MaxFiles: 2, WhenFull: FullRefuse, Append: true})
	long := strings.Repeat("r", 3<<10)
	for i := 0; a.Commit(t.Context(), Event{Kind: RequestAdmitted, Reason: long}) == nil; i++ {
		if i > 1000 {
			t.Fatal("the log never filled")
		}
	}
	if err := a.Close(t.Context()); !errors.Is(err, ErrIncomplete) {
		t.Errorf("close of a full log: %v, want %v", err, ErrIncomplete)
	}
	if marked(t, path) {
		t.Error("a full log ends with audit.closed")
	}
}

// The signature of the last checkpoint takes longer than the bound: the closing
// batch is ready, but its write has not begun, so it is left out for good.
func TestClosingBatchDoesNotBeginAfterTheBound(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(folder, "audit.log")
		a := OpenAudit(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true,
			Signer: func([]byte) (string, []byte, error) {
				synctest.Sleep(AuditDrainWait)
				return "key", []byte("signature"), nil
			}})
		if err := a.Commit(t.Context(), Event{Kind: RequestAdmitted}); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), AuditDrainWait)
		defer cancel()
		if err := a.Close(ctx); err == nil {
			t.Error("the close took its whole bound and reported success")
		}
		<-a.done
		if err := a.Close(t.Context()); err == nil {
			t.Error("a close that missed its bound became a success later")
		}
		if marked(t, path) {
			t.Error("audit.closed was written after the bound")
		}
	})
}
