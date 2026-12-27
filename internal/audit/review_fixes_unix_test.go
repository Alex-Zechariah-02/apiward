// Regression test for R04 on Unix: ordinary commits refuse after lock replacement.

//go:build !windows

package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestOrdinaryCommitAfterLockReplacement(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	a := OpenAudit(path, Settings{MaxBytes: 64 << 20, MaxFiles: 4, WhenFull: FullRefuse, Append: true})
	if err := a.OpenErr(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = a.Close(context.Background())
	})
	if err := a.Commit(context.Background(), Event{Kind: RequestAdmitted, RequestID: "before-swap"}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// Replace the lock file while leaving the parent folder and active file intact.
	lockPath := path + ".lock"
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// A small ordinary commit (far below MaxBytes, no rotation) must be refused.
	if err := a.Commit(context.Background(), Event{Kind: RequestAdmitted, RequestID: "after-swap"}); err == nil {
		t.Fatal("ordinary Commit succeeded after lock replacement, want refusal")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("active file modified after lock replacement: len %d -> %d", len(before), len(after))
	}
}
