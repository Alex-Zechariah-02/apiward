// An archived file whose plain name matches a file in the log folder is
// listed beside it when it holds other records; a copy of the same records
// is listed once, as the live file.

package audit

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestDifferentArchivedCopyStaysListed(t *testing.T) {
	t.Parallel()
	name := filepath.Base(securitylog.RotatedName("audit.log", time.Date(2026, 12, 20, 9, 15, 4, 0, time.UTC)))
	listed := func(t *testing.T, liveContent, packedContent string) []securitylog.File {
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.log")
		archive := filepath.Join(dir, "archive")
		if err := os.Mkdir(archive, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(liveContent), 0o600); err != nil {
			t.Fatal(err)
		}
		src := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(src, []byte(packedContent), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := pack(t.Context(), src, archive, unboundedArchive); err != nil {
			t.Fatal(err)
		}
		files, err := RotatedFiles(path, archive)
		if err != nil {
			t.Fatal(err)
		}
		return files
	}
	live := `{"time":"2026-12-20T09:15:04Z","kind":"request.admitted"}` + "\n"
	other := `{"time":"2026-12-20T09:16:04Z","kind":"request.admitted"}` + "\n"

	different := listed(t, live, other)
	if len(different) != 2 {
		t.Fatalf("%d files listed for other content, want 2: %+v", len(different), different)
	}
	names := map[string]bool{}
	for _, f := range different {
		names[f.Name] = true
	}
	if !names[name] || !names[name+securitylog.PackedSuffix] {
		t.Fatalf("listed %v, want the plain file and its packed archived copy", names)
	}

	same := listed(t, live, live)
	if len(same) != 1 || same[0].Name != name || same[0].Packed {
		t.Fatalf("same content listed %+v, want the plain file only", same)
	}
}
