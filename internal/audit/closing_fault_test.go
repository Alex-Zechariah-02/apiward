//go:build faultinject

// The bound passes while the closing batch is being written.

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Once its write has begun, the closing batch is finished also after the bound: it
// proves the drain, and only the missed bound is reported.
func TestBegunClosingBatchIsFinished(t *testing.T) {
	// Serial: the fault switch applies to the entire process.
	dir := t.TempDir()
	path, hold := filepath.Join(dir, "audit.log"), filepath.Join(dir, "hold")
	a := OpenAudit(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true})
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWAY_AUDIT_HOLD", hold)
	const bound = 2 * time.Second
	by := time.Now().Add(bound)
	a.Drain(by)
	waitFor(t, by, "the closing write to begin", func() bool { return fileExists(hold + ".held") })
	ctx, cancel := context.WithDeadline(t.Context(), by.Add(bound/20))
	defer cancel()
	var early *Incomplete
	if err := a.Close(ctx); !errors.As(err, &early) || early.Steps[0].Step != StepClosing {
		t.Errorf("close beside the held write: %v, want the step %q", err, StepClosing)
	}
	if err := os.Remove(hold); err != nil {
		t.Fatal(err)
	}
	var final *Incomplete
	if err := a.Close(t.Context()); !errors.As(err, &final) || len(final.Steps) != 1 || final.Steps[0].Step != StepBound {
		t.Errorf("the result: %v, want only the step %q", err, StepBound)
	}
	if !marked(t, path) {
		t.Error("a closing batch whose write had begun was given up")
	}
}
