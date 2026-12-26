//go:build faultinject

// The first batch of a file whose rotation met a full disk.

package audit

import (
	"crypto"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

// The batch of a rotation is refused for want of space, so another batch is the
// first of the new file. It holds the checkpoint too: the file verifies without the
// files before it.
func TestFileAfterAFullDiskIsAnchored(t *testing.T) {
	// Serial: the fault point reads the process environment.
	armed := filepath.Join(t.TempDir(), "armed")
	t.Setenv("GATEWAY_FAULT", "audit-full")
	t.Setenv("GATEWAY_FAULT_ARMED", armed)
	synctest.Test(t, func(t *testing.T) {
		private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
		path := filepath.Join(t.TempDir(), "audit.log")
		a := OpenAudit(path, Settings{MaxBytes: 4 << 10, MaxFiles: 100, WhenFull: FullRefuse, Append: true,
			Signer: func(message []byte) (string, []byte, error) { return "key", ed25519.Sign(private, message), nil }})
		commit := func() error {
			return a.Commit(t.Context(), Event{Kind: RequestAdmitted, RequestID: NewRequestID()})
		}
		if err := commit(); err != nil {
			t.Fatal(err)
		}
		record, _, _, _ := a.Usage()
		for {
			active, _, _, _ := a.Usage()
			if active+record > 4<<10 {
				break // the next record rotates the file
			}
			if err := commit(); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(armed, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := commit(); err == nil {
			t.Fatal("a full disk took a record")
		}
		if err := os.Remove(armed); err != nil {
			t.Fatal(err)
		}
		<-time.After(2 * spaceRetry)
		if err := commit(); err != nil {
			t.Fatal(err)
		}
		if err := a.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, _, files, _ := a.Usage(); files != 2 {
			t.Fatalf("the log has %d files, want 2", files)
		}
		report, err := VerifyChain([]string{path}, map[string]crypto.PublicKey{"key": private.Public()})
		if err != nil {
			t.Fatal(err)
		}
		if !report.Valid() {
			t.Errorf("the verification of the file alone reports %v", report.Problems)
		}
	})
}
