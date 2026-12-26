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
	for name, maxBytes := range map[string]int64{"few": 4 << 10, "more than the room of receipts": receiptRoom} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "audit.log")
			start := func() *AuditLog {
				return OpenAudit(path, Settings{MaxBytes: maxBytes, MaxFiles: 3, WhenFull: FullRefuse, Append: true, OutcomeWindow: time.Hour})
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
			if err != nil {
				t.Fatalf("the receipt: %v", err)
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
			if unknown != admitted {
				t.Errorf("%d owed outcomes written, want %d", unknown, admitted)
			}
		})
	}
}

// A crash with every request open that the largest data.max_in_flight allows, in
// a full folder: the start owes a record for each, and the archive empties it.
func TestFullLogRecoversEveryOpenRequest(t *testing.T) {
	t.Parallel()
	const open = 65536
	dir := t.TempDir()
	path, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
	a := newLog(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: 3, WhenFull: FullRefuse, Append: true})
	if _, err := a.open(); err != nil {
		t.Fatal(err)
	}
	batch := make([]*auditEntry, BatchSize)
	admit := func() {
		for i := range batch {
			batch[i] = &auditEntry{event: a.stamp(Event{Kind: RequestAdmitted, RequestID: NewRequestID()})}
		}
		if err := a.writeBatch(batch, internalBatch); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		admit()
		if err := a.rotate(); err != nil {
			t.Fatal(err)
		}
	}
	for range open/BatchSize - 2 {
		admit()
	}
	if err := a.file.Close(); err != nil {
		t.Fatal(err)
	}
	b := OpenAudit(path, Settings{MaxBytes: 4 << 10, MaxFiles: 3, WhenFull: FullRefuse, Append: true, OutcomeWindow: time.Hour, Storage: Storage{Archive: archive}})
	waitFor(t, time.Now().Add(2*time.Minute), "admission to resume", func() bool {
		return b.Commit(t.Context(), Event{Kind: RequestForwarded}) == nil
	})
	if err := b.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	unknown, counted := 0, uint64(0)
	for _, e := range logRecords(t, path, archive) {
		switch e.Kind {
		case RequestUnknown:
			unknown++
		case "audit.reconciled":
			counted += e.Counts["outcome_unknown"]
		}
	}
	if unknown != open || counted != open {
		t.Errorf("%d outcomes written and %d counted, want %d", unknown, counted, open)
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

// Ordinary records of the largest file leave receipts their whole room.
func TestLargestFileKeepsReceiptRoom(t *testing.T) {
	t.Parallel()
	a := OpenAudit(filepath.Join(t.TempDir(), "audit.log"), Settings{MaxBytes: MaxAuditBytes, MaxFiles: 2, WhenFull: FullRefuse, Append: true})
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	_, limit, _, _ := a.Usage()
	if room := receiptBound(limit) - limit; room != receiptRoom {
		t.Errorf("records up to %d leave receipts %d bytes, want %d", limit, room, receiptRoom)
	}
}
