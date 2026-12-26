// Which of two files of one name the readers get while one is at fault.

package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Readers get the whole copy of a damaged file, from the running log and from a
// listing without its archiver.
func TestReadersPreferTheWholeCopy(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change   func([]byte)
		unproven int
	}{"header": {header, 1}, "payload": {damage, 0}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, r := fullLog(t)
			f := &faulty{T: t, log: a, r: r, file: stored(t, a.path, r.dir, r.live)[0]}
			f.pack()
			f.store()
			quietly(t, f.file.Path(), tc.change)
			r.pass()
			a.archive.known.Store(r.known.Load()) // the log's own archiver was stopped
			check := func(found Listing) {
				t.Helper()
				same := 0
				for _, listed := range found.Files {
					if listed.Plain() == f.file.Plain() {
						same++
						if !listed.Archived {
							t.Errorf("%s is listed, want its whole copy", listed.Path())
						}
					}
				}
				if len(found.Unproven) != tc.unproven {
					t.Errorf("%d files listed as unproven, want %d", len(found.Unproven), tc.unproven)
				}
				if same != 1 || len(found.Hidden) != 1 || found.Hidden[0].Path() != f.file.Path() {
					t.Errorf("%d files of the name listed and %v hidden, want one, and the damaged file", same, found.Hidden)
				}
			}
			if err := a.Snapshot(t.Context(), func(s Snapshot) error {
				check(s.Listing)
				return s.Active.Close()
			}); err != nil {
				t.Fatal(err)
			}
			found, err := ListFiles(a.path, r.dir)
			if err != nil {
				t.Fatal(err)
			}
			check(found)
			// The knowledge goes with the file.
			if err := os.Chtimes(f.file.Path(), time.Time{}, time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := r.begin(f.file); err != nil {
				t.Fatal(err)
			}
			if known := r.known.Load(); known == nil || len(*known) != 0 {
				t.Errorf("the readers are still told %v of the file before", known)
			}
		})
	}
}

// A copy of a plain file is damaged in the middle: a snapshot lists the original
// alone, as each request would come twice with both, also once the archiver knows.
func TestDamagedPlainCopyIsNotListed(t *testing.T) {
	t.Parallel()
	a, r := fullLog(t)
	r.plain = true
	first := stored(t, a.path, r.dir, r.live)[0]
	large := bytes.Repeat(readBytes(t, first.Path()), 8)
	other := bytes.Clone(large)
	other[len(other)/2] ^= 1
	if err := errors.Join(os.WriteFile(first.Path(), large, 0o600), os.WriteFile(filepath.Join(r.dir, first.Name), other, 0o600)); err != nil {
		t.Fatal(err)
	}
	r.pass()
	if p := r.recorded[first.Name]; p == nil || p.state != fileTaken {
		t.Fatalf("the original is remembered as %+v, want its name taken", p)
	}
	a.archive.known.Store(r.known.Load())
	if err := a.Snapshot(t.Context(), func(s Snapshot) error {
		for _, listed := range s.Files {
			if listed.Plain() == first.Plain() && listed.Path() != first.Path() {
				t.Errorf("%s is listed beside the original", listed.Path())
			}
		}
		if len(s.Copies) != 1 {
			t.Errorf("copies %v, want the damaged one, which the outcome lookup reads", s.Copies)
		}
		return s.Active.Close()
	}); err != nil {
		t.Fatal(err)
	}
}
