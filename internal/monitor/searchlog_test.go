// Security log searches retried while audited files rotate under them.

package monitor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestSearchLogRepeatsAfterRotation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	writeAuditFile(t, active, 1, 2, "")
	moved := false
	list := func() ([]string, []string, error) {
		files, missing, err := LogFiles(active, "")
		if err != nil || moved {
			return files, missing, err
		}
		moved = true
		return files, missing, rotate(active, 1)
	}
	result, err := searchLog(t.Context(), active, list, nil, Query{}, 100, PageScan)
	if err != nil {
		t.Fatal(err)
	}
	if refs := refsOf(result.Items); !slices.Equal(refs, []string{"2", "1"}) || len(result.Missing) != 0 {
		t.Fatalf("renamed file's requests = %v, missing %v", refs, result.Missing)
	}
}

func TestSearchLogStopsWhenFilesKeepMoving(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	writeAuditFile(t, active, 1, 2, "")
	calls := 0
	list := func() ([]string, []string, error) {
		files, missing, err := LogFiles(active, "")
		if err != nil {
			return nil, nil, err
		}
		calls++
		// rotate's marker keeps one event ID; a fresh one keeps the file moving.
		name := fmt.Sprintf("audit.log.%d", calls)
		if err := os.Rename(active, filepath.Join(dir, name)); err != nil {
			return nil, nil, err
		}
		marker := fmt.Sprintf(`{"event_id":"moved-%d","kind":"audit.rotated","file":"%s"}`, calls, name) + "\n"
		if err := os.WriteFile(active, []byte(marker), 0o600); err != nil {
			return nil, nil, err
		}
		return files, missing, nil
	}
	result, err := searchLog(t.Context(), active, list, nil, Query{}, 100, PageScan)
	if !errors.Is(err, errRotating) || calls != maxListings {
		t.Fatalf("files moving at every listing: %+v, %v after %d listings", result, err, calls)
	}
}
