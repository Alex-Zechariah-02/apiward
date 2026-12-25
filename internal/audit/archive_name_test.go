// An archive transfer keeps a different archived file of the same name:
// the rotated file stays in the log folder, and the pass goes on.

package audit

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestArchiveKeepsDifferentFileOfSameName(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"packed", "plain"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			other, live, archive := t.TempDir(), t.TempDir(), t.TempDir()
			name := "audit-2026-11-20T01-00-00.000.log"
			source := filepath.Join(other, name)
			content := []byte(`{"time":"2026-11-20T01:00:00Z","kind":"request.forwarded"}` + "\n")
			if err := os.WriteFile(source, content, 0o600); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(archive, name)
			if mode == "packed" {
				if _, err := pack(t.Context(), source, archive, unboundedArchive); err != nil {
					t.Fatal(err)
				}
				target += securitylog.PackedSuffix
			} else {
				held, err := os.ReadFile(source)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(target, held, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			rotated := filepath.Join(live, name)
			line := `{"time":"2026-11-20T01:00:01Z","kind":"request.refused"}` + "\n"
			if err := os.WriteFile(rotated, []byte(line), 0o600); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(rotated)
			if err != nil {
				t.Fatal(err)
			}
			r := &archiver{log: &AuditLog{}, dir: archive, plain: mode == "plain", ctx: t.Context()}
			if _, err := r.store(securitylog.File{Name: name, Dir: live, Bytes: info.Size()}, opened(t, r.dir)); !errors.Is(err, errNameTaken) {
				t.Fatalf("storing over a different archived file: %v, want %v", err, errNameTaken)
			}
			after, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, before) {
				t.Fatal("the archived file of that name changed")
			}
		})
	}
}

func TestArchiveDirectoryNameKeepsPassGoing(t *testing.T) {
	t.Parallel()
	live := t.TempDir()
	path := filepath.Join(live, "audit.log")
	log := OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 8, WhenFull: FullRefuse, Append: true})
	t.Cleanup(func() {
		if err := log.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	archive := t.TempDir()
	r := newArchiver(log, Storage{Archive: archive, Plain: false})
	t.Cleanup(r.cancel)
	older := "audit-2026-11-20T01-00-00.000.log"
	newer := "audit-2026-11-20T02-00-00.000.log"
	if err := os.WriteFile(filepath.Join(live, older), []byte(`{"time":"2026-11-20T01:00:00Z","kind":"request.forwarded"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(live, newer), []byte(`{"time":"2026-11-20T02:00:00Z","kind":"request.forwarded"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(archive, older+securitylog.PackedSuffix), 0o700); err != nil {
		t.Fatal(err)
	}
	r.pass()
	if info, err := os.Stat(filepath.Join(archive, newer+securitylog.PackedSuffix)); err != nil || !info.Mode().IsRegular() {
		t.Fatal("the pass did not archive the rotated file after the blocked one")
	}
	if info, err := os.Stat(filepath.Join(live, older+securitylog.PackedSuffix)); err != nil || !info.Mode().IsRegular() {
		t.Fatal("the blocked rotation did not stay packed in the log folder")
	}
}
