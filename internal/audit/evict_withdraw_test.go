//go:build faultinject

// An eviction record whose wait ended before the writer took it is never
// written, so the archiver's next pass records the file once.

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWithdrawnEvictionRecordIsNotWritten(t *testing.T) {
	// Serial: the writer hold applies to the entire process.
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	a := OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 4})
	hold := filepath.Join(dir, "hold")
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWAY_AUDIT_HOLD", hold)
	committed := make(chan error, 1)
	go func() { committed <- a.Commit(context.Background(), Event{Kind: RequestAdmitted}) }()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	deadline := time.After(10 * time.Second)
	for !fileExists(hold + ".held") {
		select {
		case <-poll.C:
		case <-deadline:
			t.Fatal("the writer was not held")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := a.commitEviction(ctx, Event{Kind: KindEvicted, File: "old.log"}, 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("eviction record wait: %v, want the deadline", err)
	}
	if err := os.Remove(hold); err != nil {
		t.Fatal(err)
	}
	if err := <-committed; err != nil {
		t.Fatal(err)
	}
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, e := range records(t, path) {
		if e.Kind == KindEvicted {
			t.Fatal("an eviction record its caller withdrew was written")
		}
	}
}
