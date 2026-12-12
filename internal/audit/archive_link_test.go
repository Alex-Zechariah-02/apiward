// An archive path may reach its folder through a link: link/.. names the
// link target's parent, which os.Stat resolves but filepath.Join cleans
// back into the log folder. A pass must move each rotated file to the
// folder the path resolves to, not copy it onto itself and delete the
// only copy.

//go:build !windows

package audit

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

// The archive is <log>/link/..: os.Stat follows link and names the second
// folder, while filepath.Join would clean the same string into the log
// folder. The rotated file must land in the resolved folder.
func TestArchiveLinkParentKeepsRotatedFile(t *testing.T) {
	t.Parallel()
	live := t.TempDir()
	path := filepath.Join(live, "audit.log")
	log := OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 8, WhenFull: FullRefuse, Append: true})
	t.Cleanup(func() {
		if err := log.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	other := t.TempDir()
	sub := filepath.Join(other, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sub, filepath.Join(live, "link")); err != nil {
		t.Fatal(err)
	}
	r := newArchiver(log, Settings{Storage: Storage{Archive: filepath.Join(live, "link") + string(filepath.Separator) + "..", Plain: true}})
	t.Cleanup(r.cancel)
	name := "audit-2026-11-20T01-00-00.000.log"
	content := []byte(`{"time":"2026-11-20T01:00:00Z","kind":"request.forwarded"}` + "\n")
	if err := os.WriteFile(filepath.Join(live, name), content, 0o600); err != nil {
		t.Fatal(err)
	}
	r.pass()
	moved, err := os.ReadFile(filepath.Join(other, name))
	if err != nil {
		t.Fatal("the pass did not move the rotated file to the resolved archive folder")
	}
	if !bytes.Equal(moved, content) {
		t.Fatalf("the moved file holds %q, want %q", moved, content)
	}
}
