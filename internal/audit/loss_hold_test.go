//go:build faultinject

// Loss visibility while a batch carrying it is being written.

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A loss count a batch carries stays unconfirmed until that batch is synced.
func TestUnconfirmedCountsLossDuringWrite(t *testing.T) {
	// Serial: the fault switch applies to the entire process.
	dir := t.TempDir()
	a := OpenAudit(filepath.Join(dir, "audit.log"), Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles})
	if err := a.OpenErr(); err != nil {
		t.Fatal(err)
	}
	const pending uint64 = 3
	a.lost.Add(pending)
	hold := filepath.Join(dir, "hold")
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Remove(hold); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("removing the hold: %v", err)
		}
		if err := a.Close(context.Background()); err != nil {
			t.Errorf("closing the log: %v", err)
		}
	}()
	t.Setenv("GATEWAY_AUDIT_HOLD", hold)
	ack := make(chan error, 1)
	go func() {
		ack <- a.Commit(context.Background(), Event{Kind: RequestAdmitted})
	}()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for {
		if _, err := os.Stat(hold + ".held"); err == nil {
			break
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatal("timed out waiting for the held writer")
		}
	}
	if _, lost := a.Unconfirmed(); lost != pending {
		t.Errorf("unconfirmed loss while the write is held: %d, want %d", lost, pending)
	}
	if err := os.Remove(hold); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ack:
		if err != nil {
			t.Fatalf("commit: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the commit")
	}
	if _, lost := a.Unconfirmed(); lost != 0 {
		t.Errorf("unconfirmed loss after the write: %d, want 0", lost)
	}
	if losses := a.Losses(); losses != pending {
		t.Errorf("losses after the write: %d, want %d", losses, pending)
	}
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}
