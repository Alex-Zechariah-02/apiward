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
	line := func(id string, at time.Time) string {
		return `{"schema":8,"time":"` + at.Format(time.RFC3339Nano) + `","seq":1,"kind":"request.admitted","request_id":"` + id + `","operation":"read"}` + "\n"
	}
	if err := os.WriteFile(securitylog.RotatedName(path, now.Add(-time.Second)), []byte(line("r", now.Add(-2*time.Second))), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(line("b", now)), 0o600); err != nil {
		t.Fatal(err)
	}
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
