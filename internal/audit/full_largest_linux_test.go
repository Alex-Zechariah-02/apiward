//go:build linux

// The largest file size on a full log. The files are sparse, so they take almost
// no space, and Linux only, because NTFS writes the zeros before a record.

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// sparse makes a file at path whose only record ends at size.
func sparse(t *testing.T, path string, size int64) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	line := []byte("\n{\"kind\":\"request.admitted\"}\n")
	_, err = file.WriteAt(line, size-int64(len(line)))
	if err := errors.Join(err, file.Close()); err != nil {
		t.Fatal(err)
	}
}

// An earlier version could end a file of the largest size with one more chain
// record: the start after an unclean stop reads such a rotated file.
func TestStartReadsTheLargestRotatedFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	sparse(t, securitylog.RotatedName(path, time.Now().Add(-time.Hour)), MaxAuditBytes+chainBytes)
	a := OpenAudit(path, Settings{MaxBytes: MaxAuditBytes, MaxFiles: 4, Append: true, OutcomeWindow: time.Minute})
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if err := a.OpenErr(); err != nil {
		t.Errorf("the start: %v", err)
	}
}

func TestFullLargestFileTakesReceipts(t *testing.T) {
	t.Parallel()
	const ordinary = MaxAuditBytes - MaxRecordBytes - receiptRoom
	for name, size := range map[string]int64{"filled by this version": ordinary - 4<<10, "filled to the maximum": MaxAuditBytes - 1<<10} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "audit.log")
			sparse(t, path, size)
			moved := securitylog.RotatedName(path, time.Now().Add(-time.Hour))
			sparse(t, moved, MaxAuditBytes)
			a := OpenAudit(path, Settings{MaxBytes: MaxAuditBytes, MaxFiles: 2, WhenFull: FullRefuse, Append: true})
			t.Cleanup(func() {
				if err := a.Close(context.Background()); err != nil && !errors.Is(err, errStorageFull) {
					t.Error(err)
				}
			})
			var err error
			for err == nil {
				err = a.Commit(t.Context(), Event{Kind: RequestAdmitted})
			}
			if !errors.Is(err, errStorageFull) {
				t.Fatalf("filling the log: %v, want %v", err, errStorageFull)
			}
			if err := a.commitReceipt(t.Context(), Event{Kind: KindArchived, File: "audit-1.log", Target: placeArchive}); err != nil {
				t.Fatalf("the receipt of an archived file: %v", err)
			}
			if held := a.snapshot().active; held > MaxAuditBytes {
				t.Errorf("the active file holds %d bytes, over %d", held, MaxAuditBytes)
			}
			if err := os.Remove(moved); err != nil {
				t.Fatal(err)
			}
			if err := a.Commit(t.Context(), Event{Kind: RequestAdmitted}); err != nil {
				t.Errorf("an admission once a file left: %v", err)
			}
		})
	}
}
