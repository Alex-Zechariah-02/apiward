// Durable eviction and replacement behavior when the audit file cannot grow.

package audit

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func recoveryLog(t *testing.T) *AuditLog {
	t.Helper()
	a := &AuditLog{
		boot:     "test",
		path:     filepath.Join(t.TempDir(), "audit.log"),
		opener:   os.OpenFile,
		closer:   (*os.File).Close,
		maxBytes: DefaultAuditBytes,
		maxFiles: DefaultAuditFiles,
	}
	if _, err := a.open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if a.file != nil {
			if err := a.file.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	return a
}

func recoveryEntry(a *AuditLog, kind, file string) *auditEntry {
	return &auditEntry{event: a.stamp(Event{Kind: kind, File: file})}
}

func diskFullError() error {
	if runtime.GOOS == "windows" {
		return syscall.Errno(112)
	}
	return syscall.ENOSPC
}

func recoverySeed(t *testing.T, a *AuditLog) int64 {
	t.Helper()
	if err := a.writeBatch([]*auditEntry{recoveryEntry(a, RequestAdmitted, "")}, internalBatch); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(a.path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Size()
}

func TestSpaceEvictionPreservesRotatedMarkerAndFile(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	recoverySeed(t, a)
	if err := a.rotate(); err != nil {
		t.Fatal(err)
	}
	files := rotated(t, a.path)
	if len(files) != 1 {
		t.Fatalf("rotation left %d retired files, want 1", len(files))
	}
	previous := filepath.Base(files[0])
	if err := a.enterNoSpace(diskFullError()); !errors.Is(err, errNoSpace) {
		t.Fatal(err)
	}
	a.lost.Store(2)
	if err := a.writeEviction(recoveryEntry(a, KindEvicted, "older.log")); err != nil {
		t.Fatal(err)
	}
	got := records(t, a.path)
	if len(got) != 2 || got[0].Kind != KindRotated || got[0].File != previous || got[1].Kind != KindEvicted {
		t.Errorf("fresh file has %v, want rotation marker followed by eviction", got)
	}
	if lost := a.Lost(); lost != 2 {
		t.Errorf("eviction consumed pending losses: %d, want 2", lost)
	}
	if err := a.failWrite(syscall.EIO, "sync_failed"); !errors.Is(err, errDown) {
		t.Fatal(err)
	}
	files = rotated(t, a.path)
	if len(files) != 2 {
		t.Fatalf("replacement left %d rotated files, want the original and the synced eviction file", len(files))
	}
	got = records(t, files[1])
	if len(got) != 2 || got[0].Kind != KindRotated || got[1].Kind != KindEvicted || got[1].File != "older.log" {
		t.Fatalf("preserved file has %v, want its marker and eviction", got)
	}
}

func TestSpaceEvictionIOErrorReplacesSuspect(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	end := recoverySeed(t, a)
	if err := a.enterNoSpace(diskFullError()); !errors.Is(err, errNoSpace) {
		t.Fatal(err)
	}
	a.prefill = true
	read, err := os.Open(a.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.file.Close(); err != nil {
		t.Fatal(errors.Join(err, read.Close()))
	}
	a.file = read
	if err := a.writeEviction(recoveryEntry(a, KindEvicted, "older.log")); !errors.Is(err, errDown) {
		t.Errorf("eviction write error: %v, want %v", err, errDown)
	}
	if err := a.closeFile(); err != nil {
		t.Fatal(err)
	}
	a.file = nil
	assertReplacement(t, a, end)
}

func TestSpaceTruncatesPrefilledTail(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	end := recoverySeed(t, a)
	a.prefill = true
	if err := a.reserve(end + 1); err != nil {
		t.Fatal(err)
	}
	if _, err := a.file.WriteAt([]byte("partial audit record"), end); err != nil {
		t.Fatal(err)
	}
	failure := a.retry(a.file, diskFullError(), diskFullError, a.releaseReserve)
	if !spaceError(failure) {
		t.Fatal(failure)
	}
	if err := a.enterNoSpace(failure); !errors.Is(err, errNoSpace) {
		t.Fatal(err)
	}
	assertFileSize(t, a, end)
	if a.filled != end {
		t.Errorf("filled end after rollback = %d, want %d", a.filled, end)
	}
}

func TestSpaceEvictionUsesSmallReserve(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	end := recoverySeed(t, a)
	a.prefill = true
	if err := a.enterNoSpace(diskFullError()); !errors.Is(err, errNoSpace) {
		t.Fatal(err)
	}
	a.evictReservePath = evictReserveName(a.path)
	if err := securitylog.MakeReserve(t.Context(), a.evictReservePath, fillStep/2); err != nil {
		t.Fatal(err)
	}
	if err := a.writeEviction(recoveryEntry(a, KindEvicted, "older.log")); err != nil {
		t.Fatal(err)
	}
	if fileExists(a.evictReservePath) || !a.Failed() {
		t.Error("eviction left its reserve in place or resumed admissions")
	}
	assertFileSize(t, a, a.size)
	if a.size <= end || a.size-end >= fillStep/2 || a.filled != a.size {
		t.Errorf("eviction grew logical end from %d to %d with filled end %d", end, a.size, a.filled)
	}
	got := records(t, a.path)
	if len(got) != 2 || got[1].Kind != KindEvicted {
		t.Fatalf("records after eviction: %v", got)
	}
	a.retrySpace()
	assertFileSize(t, a, a.size)
	if a.Failed() || a.filled != a.size {
		t.Errorf("retry health = %d, filled end = %d, logical end = %d", a.currentHealth(), a.filled, a.size)
	}
}

func assertFileSize(t *testing.T, a *AuditLog, end int64) {
	t.Helper()
	info, err := os.Stat(a.path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != end {
		t.Errorf("physical end = %d, want synced end %d", info.Size(), end)
	}
}

func TestSpaceReplaceOpenENOSPCAllowsEviction(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	end := recoverySeed(t, a)
	a.reservePath = reserveName(a.path)
	a.evictReservePath = evictReserveName(a.path)
	for _, path := range []string{a.reservePath, a.evictReservePath} {
		if err := securitylog.MakeReserve(t.Context(), path, 4096); err != nil {
			t.Fatal(err)
		}
	}
	a.archive = &archiver{wake: make(chan struct{}, 1)}
	opens := 0
	a.opener = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		opens++
		if fileExists(a.evictReservePath) {
			return nil, &os.PathError{Op: "open", Path: name, Err: diskFullError()}
		}
		return os.OpenFile(name, flag, perm)
	}
	if err := a.failWrite(syscall.EIO, "sync_failed"); !errors.Is(err, errDown) {
		t.Fatal(err)
	}
	if opens != 2 || fileExists(a.reservePath) || a.spaceFails.Load() != 1 || !a.Failed() {
		t.Errorf("reopen attempts = %d, general reserve present = %v, space failures = %d, unavailable = %v",
			opens, fileExists(a.reservePath), a.spaceFails.Load(), a.Failed())
	}
	select {
	case <-a.archive.wake:
	default:
		t.Error("reopen ENOSPC did not wake the archiver")
	}
	if err := a.writeEviction(recoveryEntry(a, KindEvicted, "older.log")); err != nil {
		t.Fatalf("eviction could not reopen a clean file: %v", err)
	}
	if !a.Failed() || a.Recoveries() != 1 {
		t.Errorf("after the eviction: unavailable %v, %d replaced files named, want unavailable and one", a.Failed(), a.Recoveries())
	}
	got := records(t, a.path)
	if len(got) != 2 || got[0].Kind != KindRecovered || got[1].Kind != KindEvicted {
		t.Errorf("clean file has %v, want the record of the replaced file and the eviction", got)
	}
	a.retrySpace()
	assertReplacement(t, a, end)
	if got = records(t, a.path); len(got) != 3 || got[2].Kind != KindRecovered || got[2].Reason != reasonSpace {
		t.Errorf("after the retry the file has %v, want the record of the returned space last", got)
	}
}

func assertReplacement(t *testing.T, a *AuditLog, end int64) {
	t.Helper()
	if a.Failed() || a.Recoveries() != 1 {
		t.Errorf("after replacement unavailable = %v, recoveries = %d, want available and one recovery", a.Failed(), a.Recoveries())
	}
	files := rotated(t, a.path)
	if len(files) != 1 {
		t.Fatalf("replacement preserved %d suspect files, want 1", len(files))
	}
	got := records(t, files[0])
	if len(got) != 1 || got[0].Kind != RequestAdmitted {
		t.Errorf("suspect file has %v, want only its original admission", got)
	}
	count := 0
	for i, e := range records(t, a.path) {
		if e.Kind != KindRecovered || e.Reason == reasonSpace {
			continue
		}
		if i != 0 {
			t.Errorf("record %d names the replaced file, want the first one", i)
		}
		count++
		if e.Reason != "sync_failed" || e.File != filepath.Base(files[0]) || e.Offset != end {
			t.Errorf("recovery has reason %q, file %q, offset %d, want sync_failed, %q, %d", e.Reason, e.File, e.Offset, filepath.Base(files[0]), end)
		}
	}
	if count != 1 {
		t.Errorf("recovery record count = %d, want 1", count)
	}
}
