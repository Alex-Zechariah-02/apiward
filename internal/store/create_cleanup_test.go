// A failed install removes its database file, so installation can be retried.

package store

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCreateStoreFailureRemovesFile(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	path := filepath.Join(t.TempDir(), "bootstrap.db")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	st, err := CreateStore(ctx, path, strings.Repeat("a", 32),
		Enrolment{Name: "root", Secret: strings.Repeat("b", 64), Permissions: PermAll, ExpiresAt: now.Add(time.Hour)},
		TransitionRecord{ID: "install-1", Kind: "operator.install", Actor: "operator:test", Target: "root", Digest: "operator"},
		now)
	if err == nil {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close: %v", closeErr)
		}
		t.Fatal("install with a cancelled context succeeded")
	}
	for _, file := range []string{path, path + "-wal", path + "-shm"} {
		if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed install left %s: %v", file, err)
		}
	}
	st, err = CreateStore(t.Context(), path, strings.Repeat("a", 32),
		Enrolment{Name: "root", Secret: strings.Repeat("b", 64), Permissions: PermAll, ExpiresAt: now.Add(time.Hour)},
		TransitionRecord{ID: "install-1", Kind: "operator.install", Actor: "operator:test", Target: "root", Digest: "operator"},
		now)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
}

// A stat failure that is not "not found" keeps its own error, so a
// permission or I/O problem is never reported as a missing database.
func TestOpenKeepsStatError(t *testing.T) {
	t.Parallel()
	// A NUL byte makes os.Stat fail with an error other than fs.ErrNotExist on every OS.
	path := filepath.Join(t.TempDir(), "a\x00b.db")
	var statErr *fs.PathError
	_, err := OpenStore(t.Context(), path)
	diagnostic := fmt.Sprint(err)
	if !errors.As(err, &statErr) || strings.Contains(diagnostic, "missing or empty") {
		t.Errorf("OpenStore: %s", diagnostic)
	}
	_, _, err = OpenForMigration(t.Context(), path)
	diagnostic = fmt.Sprint(err)
	if !errors.As(err, &statErr) || strings.Contains(diagnostic, "missing or empty") {
		t.Errorf("OpenForMigration: %s", diagnostic)
	}
}
