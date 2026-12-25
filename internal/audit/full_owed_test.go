// The start after a crash of a full log owes records about the admissions without
// an outcome, and the archiver has a receipt to write.

package audit

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestReceiptFollowsTheOwedStartupRecords(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		maxBytes int64
		fit      bool
	}{"they fit": {4 << 10, true}, "too many to fit": {receiptRoom, false}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "audit.log")
			start := func() *AuditLog {
				return OpenAudit(path, Settings{MaxBytes: tc.maxBytes, MaxFiles: 3, WhenFull: FullRefuse, Append: true, OutcomeWindow: time.Hour})
			}
			end := func(a *AuditLog) {
				if err := a.Close(context.Background()); !errors.Is(err, errStorageFull) {
					t.Fatalf("closing the full log: %v, want %v, which leaves no closing record", err, errStorageFull)
				}
			}
			a := start()
			admitted := uint64(0)
			for a.Commit(t.Context(), Event{Kind: RequestAdmitted, RequestID: NewRequestID()}) == nil {
				admitted++
			}
			end(a)
			b := start()
			err := b.commitReceipt(t.Context(), Event{Kind: KindArchived, File: "audit-1.log", Target: placeArchive})
			end(b)
			if tc.fit != (err == nil) || !tc.fit && !errors.Is(err, errStorageFull) {
				t.Fatalf("the receipt: %v, want it written %t", err, tc.fit)
			}
			unknown, reconciled := uint64(0), false
			for _, e := range records(t, path) {
				switch e.Kind {
				case RequestUnknown:
					unknown++
				case "audit.reconciled":
					reconciled = e.Counts["outcome_unknown"] == admitted
				case KindArchived:
					if unknown != admitted || !reconciled {
						t.Errorf("the receipt follows %d of %d owed outcomes, their count %t", unknown, admitted, reconciled)
					}
				}
			}
			if !tc.fit && unknown != 0 {
				t.Errorf("%d owed records written of %d: the next start would not find the others", unknown, admitted)
			}
		})
	}
}

// With its chain record, a receipt keeps the file within what a header states.
func TestReceiptBoundStaysWithinTheHeaders(t *testing.T) {
	t.Parallel()
	if got := receiptBound(DefaultAuditBytes); got != DefaultAuditBytes+receiptRoom {
		t.Errorf("the default file takes receipts up to %d, want %d", got, DefaultAuditBytes+receiptRoom)
	}
	if got := receiptBound(MaxAuditBytes - 1); got+MaxRecordBytes > MaxAuditBytes {
		t.Errorf("the largest file takes receipts up to %d, too near %d", got, MaxAuditBytes)
	}
}
