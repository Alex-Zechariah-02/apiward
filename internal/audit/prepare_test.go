// Failed attempts and rotations leave the committed prefix intact.

package audit

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRotationSignsCommittedPrefix(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	recoverySeed(t, a)
	seq, head := a.seq, a.head
	a.maxBytes = a.size
	a.signer = func([]byte) (string, []byte, error) {
		if a.seq != seq || a.head != head || a.size != 0 || a.Checkpoint() != nil || a.ChainBatches() != 1 {
			t.Errorf("during signing: seq %d, want %d, head %x, size %d", a.seq, seq, a.head, a.size)
		}
		return "key", []byte("signed"), nil
	}
	batch := []*auditEntry{recoveryEntry(a, RequestAdmitted, "")}
	if err := a.writeBatch(batch, internalBatch); err != nil {
		t.Fatal(err)
	}
	// Marker, admission, checkpoint and trailer.
	if a.seq != seq+4 || a.head == head || a.Checkpoint() == nil || a.ChainBatches() != 2 {
		t.Fatalf("after sync: seq %d, checkpoint %+v, batches %d", a.seq, a.Checkpoint(), a.ChainBatches())
	}
	assertFileSize(t, a, a.size)
}

func TestStaleCheckpointCannotCommitAfterSignerFailure(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	a.signer = func([]byte) (string, []byte, error) { return "key", []byte("signed"), nil }
	e, ok := a.checkpoint(a.head)
	if !ok {
		t.Fatal("missing initial checkpoint")
	}
	end := recoverySeed(t, a)
	seq, head := a.seq, a.head
	a.signer = func([]byte) (string, []byte, error) { return "", nil, errors.New("signing failed") }
	if err := a.write([]*auditEntry{{event: e}}, internalBatch); !errors.Is(err, errUnsigned) {
		t.Fatalf("stale checkpoint returned %v", err)
	}
	if a.Checkpoint() != nil || a.seq != seq || a.head != head || a.Failed() {
		t.Fatal("a failed renewal changed the committed prefix or disabled ordinary writes")
	}
	assertFileSize(t, a, end)
}

func TestFailedEncodingKeepsPrefix(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	end := recoverySeed(t, a)
	seq, head := a.seq, a.head
	entry := recoveryEntry(a, RequestAdmitted, "")
	// The substitute must also preserve the request identity.
	entry.event.RequestID = strings.Repeat("x", MaxRecordBytes)
	if err := a.writeBatch([]*auditEntry{entry}, countedBatch); !errors.Is(err, errAuditFailed) {
		t.Fatalf("unbounded substitute returned %v", err)
	}
	if a.seq != seq || a.head != head || a.size != end || a.ChainBatches() != 1 {
		t.Fatal("failed encoding advanced the committed prefix")
	}
	assertFileSize(t, a, end)
}

func TestFailedReservationKeepsPrefix(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	end := recoverySeed(t, a)
	seq, head := a.seq, a.head
	read, err := os.Open(a.path)
	if err != nil {
		t.Fatal(err)
	}
	writable := a.file
	a.file = read
	a.prefill = true
	a.replaced = time.Now() // Observe the failed attempt before the replacement retry.
	err = a.writeBatch([]*auditEntry{recoveryEntry(a, RequestAdmitted, "")}, internalBatch)
	a.file = writable
	if closeErr := read.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if !errors.Is(err, errDown) || a.seq != seq || a.head != head || a.size != end || a.filled != end {
		t.Fatalf("reservation failure: %v, seq %d, size %d, filled %d", err, a.seq, a.size, a.filled)
	}
	assertFileSize(t, a, end)
}

func TestRepairSeparatesIndependentEvents(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	a.repair = recoveryEntry(a, KindRecovered, "audit.log")
	a.maxBytes = 1
	batch := make([]*auditEntry, BatchSize)
	for i := range batch {
		batch[i] = recoveryEntry(a, RequestUnknown, "")
	}
	if err := a.write(batch, internalBatch); err != nil {
		t.Fatal(err)
	}
	files := rotated(t, a.path)
	if len(files) != 1 {
		t.Fatalf("repair and %d independent events left %d rotated files", len(batch), len(files))
	}
	if got := fileEvents(t, files[0]); len(got) != 1 || got[0].Kind != KindRecovered {
		t.Fatal("repair shared its file with independent events")
	}
	if got := fileEvents(t, a.path); len(got) != len(batch)+1 || got[0].Kind != KindRotated {
		t.Fatalf("new file has %d events, want marker and %d outcomes", len(got), len(batch))
	}
}

func TestRepairCannotPassReadableEnd(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	a.size = largestFile - 1
	a.repair = recoveryEntry(a, KindRecovered, "audit.log")
	// Stop before I/O even on a writer that accepts the impossible placement.
	a.startBy = time.Now().Add(-time.Second)
	// Not a refusal: a start that meets one goes on, and this log has failed.
	if err := a.flushStartup(startupBatch); !errors.Is(err, errAuditFailed) || refusal(err) {
		t.Fatalf("a repair past the largest readable file: %v, want a failed log", err)
	}
	if a.repair == nil || a.seq != 0 || a.size != largestFile-1 {
		t.Fatal("refused repair consumed its obligation or changed the prefix")
	}
}
