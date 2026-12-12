// An archive transfer keeps a different archived file of the same name:
// the rotated file stays in the log folder, and the pass goes on.

package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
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
				if _, err := pack(source, archive, unboundedArchive); err != nil {
					t.Fatal(err)
				}
				target += packedSuffix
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
			r := &archiver{log: &AuditLog{}, dir: archive, plain: mode == "plain"}
			if _, err := r.store(RotatedFile{Name: name, Dir: live, Bytes: info.Size()}, r.dir); err == nil {
				t.Fatal("a copy replaced a different archived file of the same name")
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
