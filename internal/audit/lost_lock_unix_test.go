//go:build !windows

// A process that lost the lock of its log leaves the file as its next owner has it.

package audit

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Windows refuses to delete a held lock file, so only other systems get here.
func TestStopAfterLostLockLeavesTheFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	open := func() *AuditLog {
		a := OpenAudit(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles})
		t.Cleanup(func() { _ = a.Close(context.Background()) })
		if err := a.OpenErr(); err != nil {
			t.Fatal(err)
		}
		return a
	}
	first := open()
	if err := first.Commit(t.Context(), Event{Kind: RequestAdmitted, RequestID: "one"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path + ".lock"); err != nil {
		t.Fatal(err)
	}
	second := open()
	for range 5 {
		if err := second.Commit(t.Context(), Event{Kind: RequestAdmitted, RequestID: "two"}); err != nil {
			t.Fatal(err)
		}
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(t.Context()); !errors.Is(err, ErrIncomplete) {
		t.Errorf("the stop without the lock: %v", err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, saved) {
		t.Errorf("the stop left %d of %d bytes of the next owner's file: %v", len(after), len(saved), err)
	}
}
