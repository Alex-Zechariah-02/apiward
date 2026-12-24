// The archiver keeps a packed file it cannot describe and still evicts the
// other archived files bound by the same pass.

package audit

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
	"github.com/Alex-Zechariah-02/apiward/securitylog/securitylogtest"
)

// unreadableFileKept runs the unreadable-file scenario at a one-byte archive budget.
func unreadableFileKept(t *testing.T) {
	unreadableEviction(t, false)
}

// unreadableFileCounted runs the unreadable-file scenario at a budget each file fits alone.
func unreadableFileCounted(t *testing.T) {
	unreadableEviction(t, true)
}

// unreadableEviction runs the unreadable-file scenario with the budget counted selects.
func unreadableEviction(t *testing.T, counted bool) {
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
	gz := filepath.Join(archive, packed.Name+securitylog.PackedSuffix)
	if _, err := pack(t.Context(), src, archive, 1<<30); err != nil {
		t.Fatal(err)
	}
	budget := int64(1)
	if counted {
		info, err := os.Stat(gz)
		if err != nil {
			t.Fatal(err)
		}
		budget = max(4096, info.Size()) + 1
	}
	if err := os.Remove(src); err != nil {
		t.Fatal(err)
	}
	damaged := filepath.Join(archive, "orders-security-2026-12-19T23-59-59.999.log.gz")
	if err := os.WriteFile(damaged, []byte(strings.Repeat("not gzip", 512)), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, securitylogtest.Active)
	a := OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 4, WhenFull: FullEvict,
		Storage: Storage{Archive: archive, ArchiveBytes: budget}})
	defer func() {
		if err := a.Close(context.Background()); err != nil {
			t.Errorf("closing the log: %v", err)
		}
	}()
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
	if !fileExists(damaged) {
		t.Fatal("the unreadable file was evicted")
	}
	// logRecords cannot decode the damaged file the scenario keeps.
	if err := os.Remove(damaged); err != nil {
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
