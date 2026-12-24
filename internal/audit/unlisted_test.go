// A start that cannot list the archive folder reconciles the active file
// only: an admission in a live rotated file may have its outcome in an
// archived one, so no rotated admission is marked unknown.

package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestUnlistedArchiveKeepsRotatedAdmissions(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	archive := filepath.Join(dir, "archive-file")
	if err := os.WriteFile(archive, []byte("a file, not a folder\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	seedEvents(t, securitylog.RotatedName(path, now.Add(-time.Second)), Event{Kind: RequestAdmitted, RequestID: "r", Time: now.Add(-2 * time.Second), Operation: "read"})
	seedEvents(t, path, Event{Kind: RequestAdmitted, RequestID: "b", Time: now, Operation: "read"})
	a := OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 2, Append: true, OutcomeWindow: time.Minute, Passive: true, Storage: Storage{Archive: archive}})
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	var unknown []string
	for _, e := range records(t, path) {
		if e.Kind == "request.outcome_unknown" {
			unknown = append(unknown, e.RequestID)
		}
	}
	if len(unknown) != 1 || unknown[0] != "b" {
		t.Fatalf("unknown %v, want [b]", unknown)
	}
}

// A configured archive folder that does not exist hides its files, as one that
// cannot be listed does; a log without an archive hides nothing.
func TestListFilesReportsAMissingArchive(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
	for name, tc := range map[string]struct {
		archive  string
		unlisted bool
	}{"missing": {archive, true}, "none configured": {"", false}, "there": {t.TempDir(), false}} {
		found, err := ListFiles(path, tc.archive)
		if err != nil || (found.Unlisted != nil) != tc.unlisted {
			t.Errorf("%s: unlisted %v, error %v; want unlisted %t", name, found.Unlisted, err, tc.unlisted)
		}
	}
}
