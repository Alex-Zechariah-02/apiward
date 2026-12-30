//go:build !windows

// A process that lost the lock of its log leaves the file as its next owner has it.

package audit

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// Windows refuses to delete a held lock file, so only other systems get here.
func TestStopAfterLostLockLeavesTheFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	open := func() *AuditLog {
		a := OpenAudit(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles})
		t.Cleanup(func() { _ = a.Close(context.Background()) })
		if err := a.OpenErr(); err != nil {
			t.Fatal(err)
		}
		return a
	}
	first := open()
	if err := first.Commit(t.Context(), Event{Kind: RequestAdmitted, RequestID: "one"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path + ".lock"); err != nil {
		t.Fatal(err)
	}
	second := open()
	for range 5 {
		if err := second.Commit(t.Context(), Event{Kind: RequestAdmitted, RequestID: "two"}); err != nil {
			t.Fatal(err)
		}
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(t.Context()); !errors.Is(err, ErrIncomplete) {
		t.Errorf("the stop without the lock: %v", err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, saved) {
		t.Errorf("the stop left %d of %d bytes of the next owner's file: %v", len(after), len(saved), err)
	}
}

// The test whether a folder takes a write leaves a trace, so another folder gets none.
func TestLostFolderIsNotProbed(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "log")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	a := OpenAudit(filepath.Join(dir, "audit.log"), Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Storage: Storage{Archive: filepath.Join(t.TempDir(), "archive")}})
	if err := a.OpenErr(); err != nil {
		t.Fatal(err)
	}
	defer a.Close(context.Background())
	if err := errors.Join(os.Rename(dir, dir+".old"), os.Mkdir(dir, 0o700)); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := errors.Join(os.Remove(dir), os.Rename(dir+".old", dir)); err != nil {
			t.Error(err)
		}
	}()
	before := time.Unix(1, 0)
	if err := os.Chtimes(dir, before, before); err != nil {
		t.Fatal(err)
	}
	if err := a.archive.fault(securitylog.File{Dir: dir, Name: "one.log"}, errors.New("a step failed")); err == nil {
		t.Error("the pass goes on in another folder")
	}
	if info, err := os.Stat(dir); err != nil || !info.ModTime().Equal(before) {
		t.Errorf("the other folder was written to: %v", err)
	}
}
