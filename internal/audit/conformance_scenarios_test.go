// The shared conformance list's scenarios run against a live audit log: an
// evicted file goes only after its synced record and a refused record keeps
// its file; a full disk while the log is down still evicts through the
// eviction reserve into the replacement file; a restart never writes a
// withdrawn eviction record but still evicts its file under the budget.

package audit

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
	"github.com/Alex-Zechariah-02/apiward/securitylog/securitylogtest"
)

// Every scenario in the shared list has a driver here and every driver a
// list entry; the map lives inside the test so neither side can drift.
func TestConformanceScenarios(t *testing.T) {
	t.Parallel()
	drivers := map[string]func(*testing.T){
		"evicted-before-unlink":   evictedBeforeUnlink,
		"full-disk-while-down":    evictWhileDown,
		"restart-at-eviction":     restartAtEviction,
		"unreadable-file-kept":    unreadableFileKept,
		"unreadable-file-counted": unreadableFileCounted,
	}
	scenarios := securitylogtest.Scenarios()
	listed := map[string]bool{}
	for _, s := range scenarios {
		listed[s.ID] = true
	}
	for id := range drivers {
		if !listed[id] {
			t.Errorf("driver %q is not in the shared list", id)
		}
	}
	for _, s := range scenarios {
		drive, ok := drivers[s.ID]
		if !ok {
			t.Errorf("scenario %q has no driver", s.ID)
			continue
		}
		t.Run(s.ID, drive)
	}
}

// evicted-before-unlink: the oldest archived file is deleted only after its
// synced record naming it, and an eviction the closed log refuses leaves
// its file in place. The gateway's eviction test already proves this rule.
func evictedBeforeUnlink(t *testing.T) {
	TestEvictionRecordsBeforeDeleting(t)
}

// full-disk-while-down: a down log whose replacement cannot be opened for
// want of space releases the general reserve and counts a space failure; the
// archiver evicts through the eviction reserve into the replacement file,
// whose records name the replaced file, then the evicted one, then the end of
// the outage, then the admission.
func evictWhileDown(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, securitylogtest.Active)
	archive := filepath.Join(dir, "archive")
	// The writer meets both faults itself: after the next rotation the active
	// file opens read-only, so its next write fails; then the replacement file
	// cannot open while the eviction reserve exists.
	var fault atomic.Int32 // 0 none, 1 read-only next active file, 2 full disk
	fn := func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if name == path {
			if fault.CompareAndSwap(1, 2) {
				// Windows makes a new file writable whatever the flags say.
				file, err := os.OpenFile(name, flag, perm)
				if err != nil {
					return nil, err
				}
				if err := file.Close(); err != nil {
					return nil, err
				}
				return os.Open(name)
			}
			if _, err := os.Stat(evictReserveName(path)); err == nil && fault.Load() == 2 {
				return nil, &os.PathError{Op: "open", Path: name, Err: diskFullError()}
			}
		}
		return os.OpenFile(name, flag, perm)
	}
	a := openWith(path, Settings{MaxBytes: 4 << 10, MaxFiles: 64, WhenFull: FullEvict,
		Storage: Storage{Archive: archive, ArchiveBytes: 1 << 30, Reserve: 1 << 20}}, fn)
	defer func() {
		if err := a.Close(context.Background()); err != nil {
			t.Errorf("closing the log: %v", err)
		}
	}()
	if err := a.OpenErr(); err != nil {
		t.Fatal(err)
	}
	commitUntil(t, a, func() bool {
		return len(stored(t, path, archive, archive)) >= 1 && fileExists(reserveName(path)) && fileExists(evictReserveName(path))
	})
	fault.Store(1)
	waitFor(t, time.Now().Add(10*time.Second), "a write to fail", func() bool {
		return a.Commit(context.Background(), Event{Kind: RequestAdmitted, Method: "FILL"}) != nil
	})
	admit := func() error {
		return a.Commit(context.Background(), Event{Kind: RequestAdmitted, Method: "AFTER"})
	}
	waitFor(t, time.Now().Add(10*time.Second), "admission to resume after recovery", func() bool {
		return admit() == nil
	})
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	files, err := RotatedFiles(path, archive)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range files {
		paths = append(paths, f.Path())
	}
	paths = append(paths, path)
	found := false
	for _, p := range paths {
		// The archiver can save the receipt of a rotated file at any point.
		got := slices.DeleteFunc(records(t, p), func(e Event) bool { return e.Kind == KindArchived })
		at := slices.IndexFunc(got, func(e Event) bool { return e.Kind == RequestAdmitted && e.Method == "AFTER" })
		if at < 0 {
			continue
		}
		found = true
		if want := []string{KindRecovered, KindEvicted, KindRecovered, RequestAdmitted}; !slices.Equal(kinds(got[:at+1]), want) || got[0].File == "" || got[2].Reason != reasonSpace {
			t.Errorf("%s: records %v, want %v, the first with the replaced file and the third for the returned space", p, kinds(got[:at+1]), want)
		}
		break
	}
	if !found {
		t.Fatal("no log file holds the admission after the failure")
	}
}

// restart-at-eviction: an eviction record whose wait ends is withdrawn — it
// is never written and its file stays; after a restart the archiver evicts
// the file under its budget with exactly one record naming it.
func restartAtEviction(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "archive")
	if err := os.Mkdir(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	packed := securitylogtest.Packed()
	src := filepath.Join(dir, packed.Name)
	if err := os.WriteFile(src, []byte(packed.Content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := pack(t.Context(), src, archive, 1<<30); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(src); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, securitylogtest.Active)
	// The writer is held by not starting it, as heldAudit does: the eviction
	// record waits in its one-slot channel until its wait ends.
	a := &AuditLog{boot: "test", opener: os.OpenFile, closer: (*os.File).Close, path: path, maxBytes: 1 << 20, maxFiles: 4,
		queue: make(chan *auditEntry, AuditQueueSize), evictCh: make(chan *auditEntry, 1), done: make(chan struct{}), opening: opening{last: make(chan struct{})}}
	if _, err := a.open(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), spaceRetry/20)
	defer cancel()
	if err := a.commitEviction(ctx, Event{Kind: KindEvicted, File: packed.Name}, 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("eviction record wait: %v, want the deadline", err)
	}
	go a.run()
	defer func() {
		if err := a.Close(context.Background()); err != nil {
			t.Errorf("closing the log: %v", err)
		}
	}()
	if err := a.Commit(context.Background(), Event{Kind: RequestAdmitted}); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	gz := filepath.Join(archive, packed.Name+securitylog.PackedSuffix)
	if !fileExists(gz) {
		t.Fatal("packed file lost while its record was withdrawn")
	}
	for _, e := range logRecords(t, path, archive) {
		if e.Kind == KindEvicted {
			t.Fatal("an eviction record its caller withdrew was written")
		}
	}
	a = OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 4, WhenFull: FullEvict,
		Storage: Storage{Archive: archive, ArchiveBytes: 1}})
	if err := a.OpenErr(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, time.Now().Add(10*time.Second), "the packed file to be evicted", func() bool {
		_, err := os.Stat(gz)
		return errors.Is(err, fs.ErrNotExist)
	})
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	var evicted []Event
	for _, e := range logRecords(t, path, archive) {
		if e.Kind == KindEvicted {
			evicted = append(evicted, e)
		}
	}
	if len(evicted) != 1 || evicted[0].File != packed.Name {
		t.Fatalf("%d audit.evicted records %v, want exactly one naming %q", len(evicted), evicted, packed.Name)
	}
}
