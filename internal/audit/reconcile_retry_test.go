// Startup retries keep admission closed while durable recovery lacks space.

package audit

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestFullStartupRetryKeepsFailure(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	seed, err := json.Marshal(Event{Schema: EventSchema, Time: time.Now().UTC(), Kind: "request.admitted", RequestID: NewRequestID()})
	if err != nil {
		t.Fatal(err)
	}
	seed = append(seed, '\n')
	if err := os.WriteFile(path, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	// The constructor owns recovery until the writer starts; exercise that phase.
	a := &AuditLog{path: path, opener: os.OpenFile, maxBytes: int64(len(seed)), maxFiles: 1, outcomeWindow: time.Minute}
	incomplete, err := a.open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := a.file.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := a.reconcile(incomplete); !errors.Is(err, errStorageFull) {
		t.Fatalf("recovery in a full folder: %v", err)
	}
	if !a.Failed() {
		t.Fatal("full startup did not refuse admission")
	}
	a.retryStartup()
	if !a.Failed() {
		t.Fatal("failed startup retry reopened admission before recovery was durable")
	}
	if lost := a.Losses(); lost != 0 {
		t.Errorf("retained recovery counted %d lost records", lost)
	}
}

func TestSpaceRecoveryWritesStartupBeforeRecovery(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"space", "replacement"} {
		t.Run(name, func(t *testing.T) {
			a := recoveryLog(t)
			a.startup = []*auditEntry{recoveryEntry(a, RequestUnknown, "")}
			recoverSpace(t, a, name)
			got := records(t, a.path)
			if len(got) != 2 || got[0].Kind != RequestUnknown || got[1].Kind != KindRecovered || a.Failed() {
				t.Fatalf("recovery records = %v, unavailable = %v, want startup then recovery then admission", got, a.Failed())
			}
		})
	}
}

func TestSpaceRecoveryKeepsAdmissionsClosedOnStartupFailure(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"space", "replacement"} {
		t.Run(name, func(t *testing.T) {
			a := recoveryLog(t)
			a.maxBytes = 1
			a.maxFiles = 1
			for range BatchSize + 1 {
				a.startup = append(a.startup, recoveryEntry(a, RequestUnknown, ""))
			}
			want := recoverSpace(t, a, name)
			if a.currentHealth() != want || a.Recoveries() != 0 || len(a.startup) != 1 {
				t.Errorf("after startup failure: health = %d (want %d), recoveries = %d, startup remaining = %d", a.currentHealth(), want, a.Recoveries(), len(a.startup))
			}
			for _, e := range records(t, a.path) {
				if e.Kind == KindRecovered {
					t.Error("outage recovery was recorded before startup completed")
				}
			}
		})
	}
}

func recoverSpace(t *testing.T, a *AuditLog, name string) logHealth {
	t.Helper()
	if name == "space" {
		if err := a.enterNoSpace(diskFullError()); !errors.Is(err, errNoSpace) {
			t.Fatal(err)
		}
		a.retrySpace()
		return healthNoSpace
	}
	a.fresh = true
	a.replaced = time.Now()
	if err := a.failWrite(syscall.EIO, "sync_failed"); !errors.Is(err, errDown) {
		t.Fatal(err)
	}
	a.replace()
	return healthDown
}
