// Recovery announces resumed admission after the durable writer becomes usable.

package audit

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRecoveryReportsAdmissionResumed(t *testing.T) {
	// Serial: temporarily owns the process-wide default logger.
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	t.Run("space recovered", func(t *testing.T) {
		output.Reset()
		a, _ := heldAudit(t)
		if err := a.enterNoSpace(syscall.ENOSPC); err == nil {
			t.Fatal("enterNoSpace succeeded unexpectedly")
		}
		if !a.Failed() {
			t.Fatal("no-space failure did not refuse admission")
		}
		a.retrySpace()
		if a.Failed() {
			t.Fatal("recovered storage still refuses admission")
		}
		Flush(time.Minute)
		if !strings.Contains(output.String(), "audit log has space again; protected admission resumed") {
			t.Fatalf("successful space recovery was not reported: %s", output.String())
		}
	})
	t.Run("file replaced", func(t *testing.T) {
		output.Reset()
		a, _ := heldAudit(t)
		if err := a.file.Close(); err != nil {
			t.Fatal(err)
		}
		entry := &auditEntry{event: a.stamp(Event{Kind: RequestRejected, RequestID: NewRequestID()})}
		if err := a.write([]*auditEntry{entry}, countedBatch); !errors.Is(err, errDown) {
			t.Fatalf("closed audit file: %v, want %v", err, errDown)
		}
		if a.Failed() {
			t.Fatal("replacement storage still refuses admission")
		}
		Flush(time.Minute)
		if !strings.Contains(output.String(), "audit file replaced; protected admission resumed") {
			t.Fatalf("successful replacement was not reported: %s", output.String())
		}
	})
}
