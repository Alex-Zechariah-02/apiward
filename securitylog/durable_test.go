// The durable rename, folder sync, data sync and full-disk check that both
// security logs share.

package securitylog_test

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestNoSpaceNamesFullDisks(t *testing.T) {
	t.Parallel()
	full := []error{syscall.ENOSPC}
	switch runtime.GOOS {
	case "linux":
		full = append(full, syscall.EDQUOT)
	case "windows":
		full = []error{syscall.Errno(112), syscall.Errno(39)}
	}
	for _, err := range full {
		if !securitylog.NoSpace(err) {
			t.Errorf("NoSpace(%v) = false, want true", err)
		}
		wrapped := &os.PathError{Op: "write", Path: "audit.log", Err: err}
		if !securitylog.NoSpace(wrapped) {
			t.Errorf("NoSpace(%v) = false, want true", wrapped)
		}
	}
	for _, err := range []error{syscall.EIO, syscall.EINTR, nil} {
		if securitylog.NoSpace(err) {
			t.Errorf("NoSpace(%v) = true, want false", err)
		}
	}
}

func TestSyncDataReportsClosedFile(t *testing.T) {
	t.Parallel()
	file, err := os.OpenFile(filepath.Join(t.TempDir(), "data"), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("x"); err != nil {
		t.Fatal(err)
	}
	if err := securitylog.SyncData(file); err != nil {
		t.Fatalf("SyncData on an open file: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := securitylog.SyncData(file); err == nil {
		t.Error("SyncData on a closed file: nil error, want one")
	}
}

func TestRenameReplacesFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	from := filepath.Join(dir, "from")
	to := filepath.Join(dir, "to")
	if err := os.WriteFile(from, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := securitylog.Rename(from, to); err != nil {
		t.Fatal(err)
	}
	if err := securitylog.SyncDir(dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(to)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "new" {
		t.Errorf("content of %s = %q, want %q", to, data, "new")
	}
}
