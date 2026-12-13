// The archive probe writes and removes a temporary file under a new name:
// a fixed one could be the active file when the archive folder is the log
// folder.

package audit

import (
	"context"
	"path/filepath"
	"testing"
)

func TestProbeKeepsActiveLog(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, ".probe")
	a := OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 2, Append: true})
	if err := a.Commit(context.Background(), Event{Kind: "request.admitted", RequestID: "r0"}); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	a = OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 2, Append: true, Storage: Storage{Archive: dir}})
	if err := a.Commit(context.Background(), Event{Kind: "request.admitted", RequestID: "r1"}); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range records(t, path) {
		if e.Kind == "request.admitted" {
			seen[e.RequestID] = true
		}
	}
	if !seen["r0"] || !seen["r1"] {
		t.Fatalf("admissions recorded %v, want r0 and r1", seen)
	}
}
