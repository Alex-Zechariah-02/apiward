// A log that refuses records because its folder is full, and an archive that can
// take the rotated files again.

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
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

// A start can find the active file past its bound by more than receipts may
// use, as after a lower audit_max_bytes. The archive then empties the folder.
func TestOversizeFileLeavesTheFullLog(t *testing.T) {
	t.Parallel()
	a, path, archive := archiving(t, Settings{MaxBytes: 256 << 10, MaxFiles: 3, WhenFull: FullRefuse, Append: true})
	a.archive.halt(t.Context())
	large := Event{Kind: RequestAdmitted, Subject: strings.Repeat("s", 4<<10)}
	commit := func() {
		if err := a.Commit(t.Context(), large); err != nil {
			t.Fatal(err)
		}
	}
	for a.snapshot().files < 3 {
		commit()
	}
	for a.snapshot().active <= 2*receiptRoom {
		commit()
	}
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	a = OpenAudit(path, Settings{MaxBytes: 4 << 10, MaxFiles: 3, WhenFull: FullRefuse, Append: true})
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if err := a.Commit(t.Context(), large); !errors.Is(err, errStorageFull) {
		t.Fatalf("an admission into the full log: %v, want %v", err, errStorageFull)
	}
	waiting := stored(t, path, archive, filepath.Dir(path))
	receipt := Event{Kind: KindArchived, File: waiting[0].Plain(), Target: placeArchive}
	if err := a.commitReceipt(t.Context(), receipt); err != nil {
		t.Fatalf("the receipt of an archived file: %v", err)
	}
	if err := a.Commit(t.Context(), Event{Kind: RequestAdmitted}); !errors.Is(err, errStorageFull) {
		t.Errorf("an admission after the receipt: %v, want %v", err, errStorageFull)
	}
	if err := os.Remove(waiting[0].Path()); err != nil {
		t.Fatal(err)
	}
	if err := a.Commit(t.Context(), Event{Kind: RequestAdmitted}); err != nil {
		t.Errorf("an admission once one file left: %v", err)
	}
	r := newArchiver(a, Storage{Archive: archive})
	t.Cleanup(r.cancel)
	r.pass()
	if fileExists(waiting[1].Path()) {
		t.Errorf("%s is still in the log folder", waiting[1].Name)
	}
	waitFor(t, time.Now().Add(20*time.Second), "admission to resume", func() bool {
		return a.Commit(t.Context(), Event{Kind: RequestAdmitted}) == nil
	})
}

// One batch goes whole into an empty file, so it can end past the bound of
// receipts, and the folder be full, without a restart.
func TestReceiptFollowsALargeBatch(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(securitylog.RotatedName(path, time.Now().Add(-time.Hour)), make([]byte, 4<<10), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newLog(path, Settings{MaxBytes: 4 << 10, MaxFiles: 2, WhenFull: FullRefuse, Append: true})
	if _, err := a.open(); err != nil {
		t.Fatal(err)
	}
	batch := make([]*auditEntry, BatchSize)
	for i := range batch {
		batch[i] = &auditEntry{event: a.stamp(Event{Kind: RequestAdmitted, Subject: strings.Repeat("s", 1<<10)})}
	}
	if err := a.write(batch, countedBatch); err != nil || a.size <= receiptBound(a.maxBytes) {
		t.Fatalf("a batch in an empty file: %v, %d bytes, want over %d", err, a.size, receiptBound(a.maxBytes))
	}
	if err := a.write(batch, countedBatch); !errors.Is(err, errStorageFull) {
		t.Fatalf("a second batch: %v, want %v", err, errStorageFull)
	}
	receipt := &auditEntry{event: a.stamp(Event{Kind: KindArchived, File: "audit-1.log", Target: placeArchive})}
	if err := a.writeMaintenance(receipt); err != nil {
		t.Errorf("the receipt of an archived file: %v", err)
	}
	if err := a.file.Close(); err != nil {
		t.Error(err)
	}
}

// A full log that had to close its file stays full, begins the next file as every
// rotation does, and admits again once that file alone has room.
func TestClosedFullLogReopens(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	signer := func([]byte) (string, []byte, error) { return "key", []byte("signature"), nil }
	a := newLog(path, Settings{MaxBytes: 4 << 10, MaxFiles: 2, WhenFull: FullRefuse, Append: true, Signer: signer})
	if _, err := a.open(); err != nil {
		t.Fatal(err)
	}
	admit := func() error {
		// Its waiting caller keeps a refused record out of the loss count.
		return a.write([]*auditEntry{{event: a.stamp(Event{Kind: RequestAdmitted}), done: make(chan error, 1)}}, countedBatch)
	}
	var err error
	for err == nil {
		err = admit()
	}
	if !errors.Is(err, errStorageFull) {
		t.Fatalf("filling the log: %v, want %v", err, errStorageFull)
	}
	if err := a.closeFull(); err != nil {
		t.Fatal(err)
	}
	receipt := &auditEntry{event: a.stamp(Event{Kind: KindArchived, File: "audit-1.log", Target: placeArchive})}
	if err := a.writeMaintenance(receipt); err != nil {
		t.Fatalf("the receipt in the next file: %v", err)
	}
	if got := records(t, path); len(got) != 3 || got[0].Kind != KindRotated || got[1].Kind != KindArchived || got[2].Kind != KindCheckpoint {
		t.Errorf("the next file holds %v, want its rotation, the receipt and a checkpoint", got)
	}
	if err := admit(); !errors.Is(err, errStorageFull) {
		t.Errorf("an admission into the full folder: %v, want %v", err, errStorageFull)
	}
	if err := os.Remove(rotated(t, path)[0]); err != nil {
		t.Fatal(err)
	}
	if err := admit(); err != nil {
		t.Errorf("an admission once one file left: %v", err)
	}
	if err := a.file.Close(); err != nil {
		t.Error(err)
	}
}

// A write that fails right after a full log closed its file starts another run,
// which signs nothing of the run before.
func TestClosedFullLogFailsClean(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	signer, keys := testCheckpointKeys(t)
	a := newLog(path, Settings{MaxBytes: 4 << 10, MaxFiles: 3, WhenFull: FullRefuse, Append: true, Signer: signer})
	if _, err := a.open(); err != nil {
		t.Fatal(err)
	}
	var err error
	for err == nil {
		err = a.write([]*auditEntry{{event: a.stamp(Event{Kind: RequestAdmitted})}}, countedBatch)
	}
	if !errors.Is(err, errStorageFull) {
		t.Fatalf("filling the log: %v, want %v", err, errStorageFull)
	}
	if err := a.closeFull(); err != nil {
		t.Fatal(err)
	}
	if err := a.failWrite(syscall.EIO, reasonSync); !errors.Is(err, errDown) || a.Recoveries() != 1 {
		t.Fatalf("the failed write: %v, %d recoveries, want %v and one", err, a.Recoveries(), errDown)
	}
	// The next checkpoint of the ticker signs the new run.
	if e, ok := a.checkpoint(a.head); !ok || a.write([]*auditEntry{{event: e}}, internalBatch) != nil {
		t.Fatal("the new run has no checkpoint")
	}
	if err := a.file.Close(); err != nil {
		t.Fatal(err)
	}
	report, err := VerifyChain(append(rotated(t, path), path), keys)
	if err != nil || !report.Valid() {
		t.Errorf("the untouched log: problems %v (%v)", report.Problems, err)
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
