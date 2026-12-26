// A checkpoint made while startup records are owed.

package audit

import (
	"crypto"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// A full log is stopped uncleanly and started, so its startup records are owed.
// Files are moved away and it stops at once: the owed records come before the last
// checkpoint, which must name the chain head after them.
func TestCheckpointFollowsTheOwedStartupRecords(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
		s := Settings{MaxBytes: 4 << 10, MaxFiles: 3, WhenFull: FullRefuse, OutcomeWindow: time.Hour, Append: true,
			Signer: func(message []byte) (string, []byte, error) { return "key", ed25519.Sign(private, message), nil }}
		first, second := filepath.Join(t.TempDir(), "audit.log"), filepath.Join(t.TempDir(), "audit.log")
		a := OpenAudit(first, s)
		for a.Commit(t.Context(), Event{Kind: RequestAdmitted, RequestID: NewRequestID()}) == nil {
			synctest.Sleep(time.Millisecond)
		}
		// The files as a crash leaves them (skip the held .lock file on Windows).
		entries, err := os.ReadDir(filepath.Dir(first))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.IsDir() || strings.HasSuffix(entry.Name(), ".lock") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(filepath.Dir(first), entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(filepath.Dir(second), entry.Name()), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := a.Close(t.Context()); err == nil {
			t.Log("the full log had room for its last records")
		}
		b := OpenAudit(second, s)
		synctest.Wait()
		if !b.Failed() {
			t.Fatal("the log is not full after the start")
		}
		files, err := RotatedFiles(second, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if err := os.Remove(f.Path()); err != nil {
				t.Fatal(err)
			}
		}
		if err := b.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		paths := paths(t, second)
		report, err := VerifyChain(paths, map[string]crypto.PublicKey{"key": private.Public()})
		if err != nil {
			t.Fatal(err)
		}
		if !report.Valid() {
			t.Errorf("the verification of an untouched log reports %v", report.Problems)
		}
	})
}

// paths lists the log's files, oldest first.
func paths(t *testing.T, active string) []string {
	t.Helper()
	files, err := RotatedFiles(active, "")
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range append(files, securitylog.File{Dir: filepath.Dir(active), Name: filepath.Base(active)}) {
		paths = append(paths, f.Path())
	}
	return paths
}
