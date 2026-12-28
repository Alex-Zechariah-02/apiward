//go:build faultinject

// A live reader and a second producer beside a blocked batch sync.

package audit

import (
	"errors"
	"os"
	"testing"
	"time"
)

func TestPublicationWaitsForSync(t *testing.T) {
	// Serial: the fault switch applies to the entire process.
	a, _ := heldAudit(t)
	a.queue = make(chan *auditEntry, 1)
	end := recoverySeed(t, a)
	hold := a.path + ".hold"
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWAY_FAULT", "audit-slow-sync")
	t.Setenv("GATEWAY_SYNC_HOLD", hold)
	entry := &auditEntry{event: Event{Kind: RequestAdmitted}, done: make(chan error, 1)}
	if err := a.enqueue(entry, time.Now()); err != nil {
		t.Fatal(err)
	}
	batch := a.take(nil, <-a.queue)
	result := make(chan error, 1)
	go func() { result <- a.write(batch, countedBatch) }()
	waitFor(t, time.Now().Add(5*time.Second), "sync", func() bool { return fileExists(hold + ".held") })
	read := func() int64 {
		var synced int64
		if err := a.Snapshot(t.Context(), func(s Snapshot) error {
			synced = s.Synced
			return s.Active.Close()
		}); err != nil {
			t.Error(err)
		}
		return synced
	}
	if got := read(); got != end || entry.saved.Load() || len(entry.done) != 0 || a.ChainBatches() != 1 {
		t.Errorf("during sync: end %d, want %d and no delivery", got, end)
	}
	if err := a.enqueue(&auditEntry{event: Event{Kind: RequestRejected}, done: make(chan error, 1)}, time.Now()); !errors.Is(err, errQueueFull) {
		t.Errorf("place reused during sync: %v", err)
	}
	if err := os.Remove(hold); err != nil {
		t.Fatal(err)
	}
	err := <-result
	pending, _ := a.Unconfirmed()
	if got := read(); err != nil || got <= end || !entry.saved.Load() || pending != 0 || a.ChainBatches() != 2 {
		t.Errorf("before acknowledgement: end %d, saved %v, pending %d, error %v", got, entry.saved.Load(), pending, err)
	}
	a.settle(batch, err)
	if err := <-entry.done; err != nil {
		t.Error(err)
	}
	if t.Failed() {
		return
	}
	a.Record(Event{Kind: RequestRejected})
	if a.Lost() != 0 {
		t.Error("place unavailable after acknowledgement")
	}
}
