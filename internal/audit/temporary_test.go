// A copy into the archive takes a new temporary name: files that others keep
// beside it stay as they are, and what a crash left goes.

package audit

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestTransferSparesOtherFiles(t *testing.T) {
	t.Parallel()
	const line = `{"time":"2026-01-01T00:00:00Z","kind":"request.admitted"}` + "\n"
	name := "audit-2026-01-01T00-00-00.000.log"
	for _, tc := range []struct {
		kind         string
		packed, move bool
	}{{"compressed", false, false}, {"moved plain", false, true}, {"moved compressed", true, true}} {
		t.Run(tc.kind, func(t *testing.T) {
			t.Parallel()
			live, archive := t.TempDir(), t.TempDir()
			write := func(path, text string) {
				if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			f := securitylog.File{Name: name, Dir: live, Bytes: int64(len(line))}
			write(f.Path(), line)
			if tc.packed {
				e, err := pack(t.Context(), f.Path(), live, unboundedArchive)
				if err != nil {
					t.Fatal(err)
				}
				f = securitylog.File{Name: name + securitylog.PackedSuffix, Dir: live, Bytes: e.Archived, Packed: true}
			}
			target := f.Name
			if !tc.move {
				target += securitylog.PackedSuffix
			}
			// A second name of a file outside the archive, at the name that earlier versions used.
			outside := filepath.Join(live, "outside")
			write(outside, "mine")
			if err := os.Link(outside, filepath.Join(archive, target+".tmp")); err != nil {
				t.Fatal(err)
			}
			write(filepath.Join(archive, target+".123.tmp"), "half")
			// The file was on its way in its other form when a crash came.
			for _, form := range []string{name, name + securitylog.PackedSuffix} {
				write(filepath.Join(archive, form+".77.tmp"), "half")
			}
			kept := []string{".notes.tmp", ".0123.tmp", ".4294967296.tmp", ".123.tmp.old", "..tmp"}
			for _, end := range kept {
				write(filepath.Join(archive, target+end), "mine")
			}
			if err := os.Mkdir(filepath.Join(archive, target+".7.tmp"), 0o700); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(archive)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			})
			if tc.move {
				_, err = place(t.Context(), f, root)
			} else {
				_, err = packInto(t.Context(), f.Path(), root, unboundedArchive)
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{outside, filepath.Join(archive, target+kept[0]), filepath.Join(archive, target+kept[1]), filepath.Join(archive, target+kept[2]), filepath.Join(archive, target+kept[3]), filepath.Join(archive, target+kept[4])} {
				if data, err := os.ReadFile(path); err != nil || string(data) != "mine" {
					t.Errorf("%s holds %q (%v), want it unchanged", path, data, err)
				}
			}
			// The copy, the kept files and the folder: the leftovers are gone.
			if entries, err := os.ReadDir(archive); err != nil || len(entries) != len(kept)+2 {
				t.Errorf("the archive holds %v (%v), want %d entries", entries, err, len(kept)+2)
			}
		})
	}
}
