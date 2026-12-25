// A log that refuses records because its folder is full, and an archive that can
// take the rotated files again.

package audit

import (
	"context"
	"errors"
	"testing"
	"time"
)

// fullLog is a log in refuse mode that took records until its folder was full,
// with no archiver at work, and the archiver that a test drives.
func fullLog(t *testing.T) (*AuditLog, *archiver) {
	t.Helper()
	a, _, archive := archiving(t, Settings{MaxBytes: 4 << 10, MaxFiles: 3, WhenFull: FullRefuse, Append: true})
	t.Cleanup(func() {
		// A log that is still full has no room for its closing record.
		if err := a.Close(context.Background()); err != nil && !errors.Is(err, errStorageFull) {
			t.Error(err)
		}
	})
	a.archive.halt(t.Context())
	var err error
	for err == nil {
		err = a.Commit(t.Context(), Event{Kind: RequestAdmitted})
		if err == nil && a.currentHealth() == healthFull {
			t.Fatal("a request was admitted into the full log")
		}
	}
	if !errors.Is(err, errStorageFull) {
		t.Fatalf("filling the log: %v, want %v", err, errStorageFull)
	}
	r := newArchiver(a, Storage{Archive: archive})
	t.Cleanup(r.cancel)
	return a, r
}

// The receipts pass the size bound by a fixed room at most, and admission stays
// refused meanwhile.
func TestFullLogTakesReceiptsWithinTheirRoom(t *testing.T) {
	t.Parallel()
	a, _ := fullLog(t)
	taken := 0
	receipt := Event{Kind: KindArchived, File: "audit-1.log", Target: placeArchive}
	var err error
	for ; err == nil && taken <= receiptRoom; taken++ {
		err = a.commitReceipt(t.Context(), receipt)
		if admitted := a.Commit(t.Context(), Event{Kind: RequestAdmitted}); !errors.Is(admitted, errStorageFull) {
			t.Fatalf("admission beside receipt %d: %v, want %v", taken, admitted, errStorageFull)
		}
	}
	if !errors.Is(err, errStorageFull) || taken < 2 {
		t.Errorf("after %d receipts: %v, want several and then %v", taken, err, errStorageFull)
	}
	// The end of the last receipt's batch is its chain record.
	if size, limit := a.snapshot().active, a.maxBytes+receiptRoom+MaxRecordBytes; size <= a.maxBytes || size > limit {
		t.Errorf("the active file holds %d bytes, want over %d and at most %d", size, a.maxBytes, limit)
	}
}

func TestFullLogResumesOnceTheArchiveTakesFiles(t *testing.T) {
	t.Parallel()
	a, r := fullLog(t)
	waiting := stored(t, a.path, r.dir, r.live)
	r.pass()
	// The receipts themselves may have filled another file meanwhile.
	for _, f := range waiting {
		if fileExists(f.Path()) {
			t.Errorf("%s is still in the log folder", f.Name)
		}
	}
	if len(waiting) == 0 {
		t.Error("the full log had no rotated file")
	}
	waitFor(t, time.Now().Add(20*time.Second), "admission to resume", func() bool {
		return a.Commit(t.Context(), Event{Kind: RequestAdmitted}) == nil
	})
}
