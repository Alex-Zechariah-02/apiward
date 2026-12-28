// The physical bytes of a queued event and its trailer.

package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
)

func TestQueuedBytes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, _ := heldAudit(t)
		a.boot = "0123456789abcdef"
		a.Record(Event{Kind: RequestRejected})
		batch := a.take(nil, <-a.queue)
		if err := a.write(batch, countedBatch); err != nil {
			t.Fatal(err)
		}
		a.settle(batch, nil)
		data, err := os.ReadFile(a.path)
		if err != nil {
			t.Fatal(err)
		}
		const want = `{"schema":9,"event_id":"0123456789abcdef-1","time":"2000-01-01T00:00:00Z","seq":1,"kind":"request.rejected"}
{"schema":9,"event_id":"0123456789abcdef-2","time":"2000-01-01T00:00:00Z","seq":2,"kind":"audit.chain","sha256":"99e5d9b23b9550944e777f7d4d260ae43c2eec8c98841a2506c0aeb7249c608f"}
`
		if string(data[:a.size]) != want {
			t.Errorf("queued bytes = %q, want %q", data[:a.size], want)
		}
	})
}

func BenchmarkWriteBatch(b *testing.B) {
	a := newLog(filepath.Join(b.TempDir(), "audit.log"), Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true})
	if _, err := a.open(); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := a.closeFile(); err != nil {
			b.Error(err)
		}
	})
	batch := make([]*auditEntry, BatchSize)
	for i := range batch {
		batch[i] = recoveryEntry(a, RequestAdmitted, "")
	}
	for _, n := range []int{1, BatchSize} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := a.writeBatch(batch[:n], countedBatch); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
