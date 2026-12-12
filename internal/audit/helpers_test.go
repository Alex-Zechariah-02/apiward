// Helpers shared by several test files of the package and the close tests' held log.

package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// waitFor polls cond until it holds or the limit passes.
func waitFor(t *testing.T, limit time.Time, what string, cond func() bool) {
	t.Helper()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	deadline := time.NewTimer(time.Until(limit))
	defer deadline.Stop()
	for !cond() {
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// These tests check what a graceful stop does with the audit events queued
// for the asynchronous writer. In this process the writer is held simply by
// not starting it, so events queue behind it at a known point; the gateway
// processes hold it with the fault build's GATEWAY_AUDIT_HOLD.

// heldAudit opens an audit log in a new directory without starting its
// writer; release starts it, once. When the test ends the writer is released
// and the log closed, so the file is closed before its directory is removed.
func heldAudit(t *testing.T) (*AuditLog, func()) {
	t.Helper()
	a := &AuditLog{
		boot:     "test",
		opener:   os.OpenFile,
		path:     filepath.Join(t.TempDir(), "audit.log"),
		maxBytes: DefaultAuditBytes,
		maxFiles: DefaultAuditFiles,
		queue:    make(chan *auditEntry, AuditQueueSize),
		done:     make(chan struct{}),
	}
	if _, err := a.open(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release := func() { once.Do(func() { go a.run() }) }
	t.Cleanup(func() {
		release()
		// A test that closed the log judged that close itself; a later close
		// reports the same state again.
		a.mu.Lock()
		judged := a.closing
		a.mu.Unlock()
		if err := a.Close(context.Background()); err != nil && !judged {
			t.Errorf("closing the log: %v", err)
		}
	})
	return a, release
}

// fileRecord is what these tests read of one audit record.
type fileRecord struct {
	Kind      string `json:"kind"`
	RequestID string `json:"request_id"`
	Seq       uint64 `json:"seq"`
	Lost      uint64 `json:"lost"`
	Reason    string `json:"reason"`
	File      string `json:"file"`
}

// fileEvents reads every record of an audit file.
func fileEvents(t *testing.T, path string) []fileRecord {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var events []fileRecord
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var e fileRecord
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("audit line is not one record: %q", line)
		}
		// The chain and a clean stop's last record have their own tests.
		if e.Kind == closedKind || e.Kind == "audit.chain" {
			continue
		}
		events = append(events, e)
	}
	return events
}

// lossCounted sums the audit.loss records of events.
func lossCounted(events []fileRecord) uint64 {
	var n uint64
	for _, e := range events {
		if e.Kind == "audit.loss" {
			n += e.Lost
		}
	}
	return n
}

// lossRecords counts the audit.loss records of events.
func lossRecords(events []fileRecord) uint64 {
	var n uint64
	for _, e := range events {
		if e.Kind == "audit.loss" {
			n++
		}
	}
	return n
}

// isClosing reports whether a's close has begun.
func isClosing(a *AuditLog) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.closing
}
