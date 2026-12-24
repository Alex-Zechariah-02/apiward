// Archive capacity and backlog tests run a complete archiving pass against real files.

package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestRefuseArchiveRespectsBudgetDuringFirstPass(t *testing.T) {
	t.Parallel()
	line := []byte("{\"kind\":\"request.admitted\"}\n")
	size := int64(len(line))
	for _, test := range []struct {
		name   string
		seed   bool
		copied bool
		room   int64
		stored int
		live   int
	}{
		{name: "already full", seed: true, room: size, stored: 1, live: 2},
		{name: "fills during pass", room: size, stored: 1, live: 1},
		{name: "file larger than remaining room", seed: true, room: size + 1, stored: 1, live: 2},
		{name: "finishes interrupted copy at the bound", seed: true, copied: true, room: size, stored: 1, live: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			path, r := archivePass(t, Storage{ArchiveBytes: test.room, Plain: true})
			saveRotated(t, path+".2", line)
			saveRotated(t, path+".3", line)
			if test.seed {
				// The archiver made the folder at its start.
				if err := os.MkdirAll(r.dir, 0o700); err != nil {
					t.Fatal(err)
				}
				suffix := ".1"
				if test.copied {
					suffix = ".2"
				}
				saveRotated(t, filepath.Join(r.dir, filepath.Base(path)+suffix), line)
			}
			r.pass()
			inArchive := stored(t, path, r.dir, r.dir)
			inLive := stored(t, path, r.dir, r.live)
			if len(inArchive) != test.stored || len(inLive) != test.live {
				t.Errorf("after first pass: %d archived and %d live, want %d archived and %d live", len(inArchive), len(inLive), test.stored, test.live)
			}
			state, _ := (&AuditLog{archive: r}).Archive()
			if state.Bytes != int64(test.stored)*size {
				t.Errorf("reported archive bytes = %d, want %d", state.Bytes, int64(test.stored)*size)
			}
		})
	}
}

func TestRefuseArchiveKeepsOversizedCompressedFileLive(t *testing.T) {
	t.Parallel()
	path, r := archivePass(t, Storage{ArchiveBytes: 1})
	saveRotated(t, path+".1", []byte("{\"kind\":\"request.admitted\"}\n"))
	r.pass()
	if files := stored(t, path, r.dir, r.dir); len(files) != 0 {
		t.Errorf("archive with a one-byte budget published %v", files)
	}
	if files := stored(t, path, r.dir, r.live); len(files) != 1 || !files[0].Packed {
		t.Fatalf("live files = %v, want one compressed file", files)
	}
}

func TestArchiveReportsPackedFilesWaitingInLiveFolder(t *testing.T) {
	t.Parallel()
	path, r := archivePass(t, Storage{})
	// A file where the folder the archiver made at its start was.
	if err := os.Remove(r.dir); err != nil {
		t.Fatal(err)
	}
	saveRotated(t, r.dir, nil)
	for _, n := range []string{".1", ".2", ".3"} {
		saveRotated(t, path+n, []byte("{\"kind\":\"request.admitted\"}\n"))
	}
	r.pass()
	files := stored(t, path, "", r.live)
	if len(files) != 3 {
		t.Fatalf("live files = %v, want three", files)
	}
	for _, f := range files {
		if !f.Packed {
			t.Fatalf("%s was not compressed in the live folder", f.Name)
		}
	}
	log := &AuditLog{archive: r}
	state, _ := log.Archive()
	if state.Waiting != 3 {
		t.Errorf("archive reports %d files waiting, want three", state.Waiting)
	}
	if err := os.Remove(r.dir); err != nil {
		t.Fatal(err)
	}
	r.pass()
	state, _ = log.Archive()
	if state.Waiting != 0 || len(stored(t, path, r.dir, r.dir)) != 3 {
		t.Errorf("after archive recovery: waiting=%d, want zero and all three files archived", state.Waiting)
	}
}

// A crash between the compression in the log folder and the deletion leaves
// both copies there: the next pass finishes that deletion, also without a
// usable archive.
func TestInterruptedLivePackingFinishes(t *testing.T) {
	t.Parallel()
	path, r := archivePass(t, Storage{})
	if err := os.Remove(r.dir); err != nil {
		t.Fatal(err)
	}
	saveRotated(t, r.dir, nil)
	plain := path + ".1"
	saveRotated(t, plain, []byte("{\"kind\":\"request.admitted\"}\n"))
	if _, err := pack(plain, r.live, unboundedArchive); err != nil {
		t.Fatal(err)
	}
	r.pass()
	if fileExists(plain) || !fileExists(plain+securitylog.PackedSuffix) {
		t.Fatalf("plain file present %t, compressed file present %t; want only the compressed one", fileExists(plain), fileExists(plain+securitylog.PackedSuffix))
	}
	moves := 0
	for _, e := range records(t, path) {
		if e.Kind == KindArchived && e.File == filepath.Base(plain) && e.Target == placeLive {
			moves++
		}
	}
	if moves != 1 {
		t.Errorf("%d records of the compression, want 1", moves)
	}
}

func archivePass(t *testing.T, storage Storage) (string, *archiver) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 8, WhenFull: FullRefuse, Append: true})
	t.Cleanup(func() {
		if err := log.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	storage.Archive = filepath.Join(dir, "archive")
	r := newArchiver(log, storage)
	t.Cleanup(r.cancel)
	return path, r
}

func saveRotated(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
