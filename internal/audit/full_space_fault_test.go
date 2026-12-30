//go:build faultinject

// A disk without space under a full folder, and an archiver that empties the folder once
// the space is back.

package audit

import (
	"errors"
	"testing"
	"time"
)

func TestFullFolderWaitsForSpace(t *testing.T) {
	// Serial: the fault switch applies to the entire process.
	t.Setenv("GATEWAY_FAULT", "")
	for _, owed := range []bool{false, true} {
		a := fullWithoutSpace(t)
		if owed {
			a.startup = []*auditEntry{recoveryEntry(a, RequestUnknown, "")}
		}
		t.Setenv("GATEWAY_FAULT", "audit-full")
		a.retryHealth()
		if a.currentHealth() != healthNoSpace {
			t.Errorf("state %d without space on the disk (a record owed: %t), want %d", a.currentHealth(), owed, healthNoSpace)
		}
		t.Setenv("GATEWAY_FAULT", "")
	}
}

func TestArchiverEmptiesTheFolderAfterSpaceReturns(t *testing.T) {
	// Serial: the fault switch applies to the entire process.
	a, r := fullLog(t)
	t.Setenv("GATEWAY_FAULT", "audit-full")
	if err := a.commitReceipt(t.Context(), Event{Kind: KindArchived, File: "audit-1.log", Target: placeArchive}); !errors.Is(err, errNoSpace) {
		t.Fatalf("a receipt without space on the disk: %v, want %v", err, errNoSpace)
	}
	t.Setenv("GATEWAY_FAULT", "")
	waitFor(t, time.Now().Add(20*time.Second), "admission to resume", func() bool {
		r.pass()
		return a.Commit(t.Context(), Event{Kind: RequestAdmitted}) == nil
	})
}
