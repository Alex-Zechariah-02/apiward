// Startup retries keep admission closed while durable recovery lacks space.

package audit

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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
