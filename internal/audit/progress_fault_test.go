//go:build faultinject

// A sync that does not return, seen while another goroutine holds the file lock.

package audit

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestBlockedSyncStalls(t *testing.T) {
	// Serial: the fault switch applies to the entire process.
	hold := filepath.Join(t.TempDir(), "hold")
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWAY_FAULT", "audit-slow-sync")
	t.Setenv("GATEWAY_SYNC_HOLD", hold)
	synctest.Test(t, func(t *testing.T) {
		a, release := heldAudit(t)
		a.timeout = patience
		release()
		first := make(chan error, 1)
		go func() { first <- admit(t, a) }()
		synctest.Wait()
		a.turn.Lock()
		wantLimit(t, a, patience)
		if err := <-first; !errors.Is(err, ErrTaken) || !fileExists(hold+".held") {
			t.Errorf("the admission in the blocked sync ended with %v, want %v", err, ErrTaken)
		}
		wantRefusal(t, a)
		a.turn.Unlock()
		if err := os.Remove(hold); err != nil {
			t.Fatal(err)
		}
		synctest.Sleep(time.Second)
		wantStalled(t, a, false, "after the sync")
		if err := admit(t, a); err != nil {
			t.Errorf("an admission after the sync: %v", err)
		}
	})
}
