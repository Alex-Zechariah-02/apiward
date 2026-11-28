//go:build linux

// Startup keeps recovery work until a retryable file failure is repaired.

package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestStartupRecoversAfterRetryableWriteFailure(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	id := NewRequestID()
	seed, err := json.Marshal(Event{Schema: EventSchema, Time: time.Now().UTC(), Kind: "request.admitted", RequestID: id})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(seed, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	var writable atomic.Bool
	opener := func(name string, flag int, mode os.FileMode) (*os.File, error) {
		if !writable.Load() {
			flag = os.O_RDONLY
		}
		return os.OpenFile(name, flag, mode)
	}
	a := openAuditWith(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true, OutcomeWindow: time.Minute}, withOpener(opener))
	t.Cleanup(func() {
		writable.Store(true)
		if err := a.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if err := a.OpenErr(); err != nil {
		t.Fatalf("retryable startup write became a permanent open failure: %v", err)
	}
	writable.Store(true)
	waitFor(t, time.Now().Add(5*spaceRetry), "startup recovery to finish", func() bool { return !a.Failed() })
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	unknown, summaries := 0, 0
	for _, event := range records(t, path) {
		switch event.Kind {
		case "request.outcome_unknown":
			if event.RequestID != id {
				t.Errorf("recovered request %q, want %q", event.RequestID, id)
			}
			unknown++
		case "audit.reconciled":
			if event.Counts["outcome_unknown"] != 1 {
				t.Errorf("recovery counts %v, want one outcome", event.Counts)
			}
			summaries++
		case "audit.loss":
			t.Errorf("retained startup work was counted as lost: %d", event.Lost)
		}
	}
	if unknown != 1 || summaries != 1 {
		t.Fatalf("recovery wrote %d outcomes and %d summaries, want one each", unknown, summaries)
	}
}
