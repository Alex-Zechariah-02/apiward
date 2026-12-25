// An archive folder may name the log folder by another path — a trailing
// separator, a link. A pass must then leave each rotated file alone instead
// of copying it onto itself, recording it archived and deleting the only
// copy.

package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestArchiveAliasKeepsRotatedFile(t *testing.T) {
	t.Parallel()
	live := t.TempDir()
	path := filepath.Join(live, "audit.log")
	log := OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 8, WhenFull: FullRefuse, Append: true})
	t.Cleanup(func() {
		if err := log.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	r := newArchiver(log, Storage{Archive: live + string(filepath.Separator), Plain: true})
	t.Cleanup(r.cancel)
	content := []byte(`{"time":"2026-11-20T01:00:00Z","kind":"request.forwarded"}` + "\n")
	rotated := filepath.Join(live, "audit-2026-11-20T01-00-00.000.log")
	if err := os.WriteFile(rotated, content, 0o600); err != nil {
		t.Fatal(err)
	}
	r.pass()
	info, err := os.Stat(rotated)
	if err != nil {
		t.Fatal("the pass deleted the rotated file")
	}
	if info.Size() != int64(len(content)) {
		t.Fatalf("the rotated file holds %d bytes, want %d", info.Size(), len(content))
	}
}

func TestSameFolderUnknownIdentity(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "missing")
	t.Run("spelled", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		same, err := securitylog.SameFolder(dir, dir+string(filepath.Separator))
		if err != nil || !same {
			t.Fatalf("securitylog.SameFolder(%q, %q) = %v, %v; want true, nil", dir, dir+string(filepath.Separator), same, err)
		}
	})
	t.Run("unknown", func(t *testing.T) {
		t.Parallel()
		if _, err := securitylog.SameFolder(t.TempDir(), p); err == nil {
			t.Fatal("a missing folder reported no error")
		}
	})
}
