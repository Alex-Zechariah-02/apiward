// What is still open when the log ends: it keeps the end from being called clean,
// and the result names it.

package audit

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Records that come after the last producer returned are refused, whatever their
// kind, and the result names each kind with its number.
func TestSubmissionAfterTheLastProducerIsNamed(t *testing.T) {
	t.Parallel()
	a, release := heldAudit(t)
	<-a.Drain(time.Now().Add(time.Minute))
	for range 2 {
		a.Record(Event{Kind: RequestForwarded})
	}
	if err := a.Commit(t.Context(), Event{Kind: RequestAdmitted}); !errors.Is(err, errAuditClosed) || !errors.Is(err, errAuditFailed) {
		t.Errorf("an admission after the last producer: %v", err)
	}
	a.Summarise("not_origin_form", "192.0.2.1")
	release()
	var incomplete *Incomplete
	err := a.Close(t.Context())
	if !errors.As(err, &incomplete) || !maps.Equal(incomplete.Refused, map[string]uint64{RequestForwarded: 2, RequestAdmitted: 1, summaryKind: 1}) {
		t.Fatalf("close after late records: %v", err)
	}
	if marked(t, a.path) {
		t.Error("the log ends with audit.closed after late records")
	}
}

// The message is what an operator reads of an incomplete stop.
func TestIncompleteSaysWhatIsOpen(t *testing.T) {
	t.Parallel()
	for want, e := range map[string]*Incomplete{
		"audit log incomplete, did not wait for requests and background work; 2 requests or background tasks still at work; the archiver was still working on a file": {
			Steps: []Failure{{Step: StepProducers}}, Producers: 2, Archiving: true},
		"audit log incomplete, did not save the accepted records (test: failed), end within the stop bound (the stop bound had passed); 3 accepted events and the count of 4 refused events not confirmed written; refused although they must be kept: admin.read 1 request.forwarded 2": {
			Steps:    []Failure{{Step: StepRecords, Err: errors.New("test: failed")}, {Step: StepBound, Err: errLate}},
			Accepted: 3, Counted: 4, Refused: map[string]uint64{RequestForwarded: 2, "admin.read": 1}},
	} {
		if got := e.Error(); got != want {
			t.Errorf("message\n %s\nwant\n %s", got, want)
		}
	}
}

// One open obligation at a time keeps the log from a clean end, and the result
// says which.
func TestOpenObligationPreventsTheCleanEnd(t *testing.T) {
	t.Parallel()
	full := &os.PathError{Op: "write", Err: diskFullError()}
	for name, tc := range map[string]struct {
		leave func(t *testing.T, a *AuditLog)
		check func(e *Incomplete) bool
	}{
		"unsaved records": {func(t *testing.T, a *AuditLog) {
			a.Record(Event{Kind: RequestRejected})
			a.Fail(errors.New("test: failed"))
		}, func(e *Incomplete) bool { return e.Accepted == 1 && errors.Is(e, errAuditFailed) }},
		"counted refusals": {func(t *testing.T, a *AuditLog) {
			a.Summarise("not_origin_form", "192.0.2.1")
			a.Fail(errors.New("test: failed"))
		}, func(e *Incomplete) bool { return e.Counted == 1 }},
		"no space": {func(t *testing.T, a *AuditLog) {
			a.path = filepath.Join(filepath.Dir(a.path), "gone", "audit.log")
			if err := a.file.Close(); err != nil {
				t.Fatal(err)
			}
			a.file = nil
			a.health.Store(int32(healthNoSpace))
			a.noteSpace(full)
		}, func(e *Incomplete) bool { return errors.Is(e, errNoSpace) }},
		"startup records": {func(t *testing.T, a *AuditLog) {
			a.startup = []*auditEntry{{event: a.stamp(Event{Kind: "audit.reconciled"})}}
			a.Fail(errors.New("test: failed"))
		}, func(e *Incomplete) bool { return errors.Is(e, errAuditFailed) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, release := heldAudit(t)
			path := a.path
			tc.leave(t, a)
			a.Drain(time.Now().Add(time.Minute))
			release()
			var incomplete *Incomplete
			if err := a.Close(t.Context()); !errors.As(err, &incomplete) || !tc.check(incomplete) {
				t.Errorf("close: %v", err)
			}
			if marked(t, path) {
				t.Error("the log ends with audit.closed")
			}
		})
	}
}

// Refusals that are only counted so far are open work: a caller that does not wait
// sees them, and their counts are written before the clean end, also when no record
// comes with them.
func TestPendingCountsAreSavedBeforeTheEnd(t *testing.T) {
	t.Parallel()
	a, release := heldAudit(t)
	const lost, refused = 3, 2
	a.lost.Add(lost)
	for range refused {
		a.Summarise("not_origin_form", "192.0.2.1")
	}
	a.Drain(time.Now().Add(time.Minute))
	if open, ok := errors.AsType[*Incomplete](a.Ended()); !ok || open.Counted != lost+refused {
		t.Errorf("before the writer runs: %v, want %d counted refusals", a.Ended(), lost+refused)
	}
	release()
	shut(t, a)
	if events := fileEvents(t, a.path); lossCounted(events) != lost || !marked(t, a.path) {
		t.Errorf("a loss of %d in the log, want %d before audit.closed", lossCounted(events), lost)
	}
}

func TestPendingLossAloneIsSaved(t *testing.T) {
	t.Parallel()
	a, release := heldAudit(t)
	a.lost.Add(1)
	release()
	shut(t, a)
	if events := fileEvents(t, a.path); len(events) != 1 || lossCounted(events) != 1 {
		t.Errorf("records %+v, want one loss record of 1", events)
	}
}

// A record that comes while the last checkpoint is signed is too late for the
// closing batch, and the result still names it.
func TestRecordDuringTheLastSignatureIsNamed(t *testing.T) {
	t.Parallel()
	signing, free := make(chan struct{}, 1), make(chan struct{})
	a := OpenAudit(filepath.Join(t.TempDir(), "audit.log"), Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true,
		Signer: func([]byte) (string, []byte, error) {
			signing <- struct{}{}
			<-free
			return "key", []byte("signature"), nil
		}})
	a.Drain(time.Now().Add(time.Minute))
	<-signing
	a.Record(Event{Kind: RequestForwarded})
	close(free)
	var incomplete *Incomplete
	if err := a.Close(t.Context()); !errors.As(err, &incomplete) || incomplete.Refused[RequestForwarded] != 1 {
		t.Errorf("close after a record during the last signature: %v", err)
	}
	if marked(t, a.path) {
		t.Error("the log ends with audit.closed after a refused record")
	}
}
