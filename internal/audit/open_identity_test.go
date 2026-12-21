// Opening the checked file and truthful startup failure reporting.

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

func TestOpenRefusesReplacedFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	seedEvents(t, path, Event{Kind: RequestAdmitted, Time: time.Now().UTC()})
	replacement := []byte("{\"kind\":\"request.rejected\"}\n")
	// The replacement is made before the swap, so it cannot reuse the
	// original's inode number, as a file made after a deletion can on Linux.
	staged := filepath.Join(filepath.Dir(path), "replacement")
	if err := os.WriteFile(staged, replacement, 0o600); err != nil {
		t.Fatal(err)
	}
	opener := func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if err := os.Rename(staged, name); err != nil {
			return nil, err
		}
		return os.OpenFile(name, flag, perm)
	}
	a := &AuditLog{
		boot:     "test",
		path:     path,
		opener:   opener,
		maxBytes: DefaultAuditBytes,
		maxFiles: DefaultAuditFiles,
	}
	if _, err := a.open(); err == nil {
		t.Fatal("open accepted a file replaced after its check")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, replacement) {
		t.Fatalf("replacement changed to %q", data)
	}
}

func TestCloseNamesStartupFailure(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	seedEvents(t, path, Event{Kind: RequestAdmitted, RequestID: "unresolved", Time: time.Now().UTC()})
	packed := securitylog.RotatedName(path, time.Now().Add(-time.Second)) + securitylog.PackedSuffix
	if err := os.WriteFile(packed, []byte("not gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := OpenAudit(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true, OutcomeWindow: time.Minute})
	openErr := a.OpenErr()
	err := a.Close(context.Background())
	if openErr == nil {
		t.Fatal("a damaged rotated file did not stop startup")
	}
	if err == nil {
		t.Fatal("close of a log whose startup failed reported success")
	}
	if !errors.Is(err, errStartFailed) {
		t.Errorf("close misstates a startup failure after the file opened: %v", err)
	}
	if !errors.Is(err, openErr) {
		t.Errorf("close %v does not carry startup failure %v", err, openErr)
	}
}
