// Eviction write failures replace files whose rollback cannot be completed.

package audit

import (
	"context"
	"errors"
	"testing"
)

func TestEvictionReplacesFileAfterRollbackFailure(t *testing.T) {
	t.Parallel()
	a, release := heldAudit(t)
	if !a.moveHealth(healthWriting, healthNoSpace) {
		t.Fatal("could not enter the no-space state")
	}
	if err := a.file.Close(); err != nil {
		t.Fatal(err)
	}
	err := a.writeEviction(&auditEntry{event: a.stamp(Event{Kind: "audit.evicted"})})
	if !errors.Is(err, errDown) {
		t.Errorf("eviction with failed rollback: %v, want %v", err, errDown)
	}
	if got := a.Recoveries(); got != 1 {
		t.Errorf("recoveries after failed rollback: %d, want 1", got)
	}
	release()
	if err := a.Close(context.Background()); err != nil {
		t.Fatalf("closing the recovered log: %v", err)
	}
}
