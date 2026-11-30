// The chain: an untouched log verifies, with its checkpoints signed; an
// altered, removed or inserted record is found.

package audit

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestChainFindsTampering(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := func(message []byte) (string, []byte, error) { return "k1", ed25519.Sign(private, message), nil }
	path := filepath.Join(t.TempDir(), "audit.log")
	a := OpenAudit(path, Settings{MaxBytes: 2 << 10, MaxFiles: 64, Append: true, Signer: signer})
	for range 20 {
		if err := a.Commit(context.Background(), Event{Kind: "request.admitted", RequestID: "r", Subject: "cust-001"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	files := append(rotated(t, path), path)
	keys := map[string]crypto.PublicKey{"k1": public}
	report, err := VerifyChain(files, keys)
	if err != nil || !report.Valid() || report.Chains == 0 || report.Checkpoints == 0 || report.Unchained != 0 {
		t.Fatalf("untouched log: %+v %v", report, err)
	}
	// Tamper a file carrying request records: the clean-stop checkpoint can
	// rotate the active file so path holds only stop records.
	target := files[0]
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"altered":  "the records before this chain record were altered, added or removed",
		"removed":  "the records before this chain record were altered, added or removed",
		"inserted": "run unknown has no verifiable checkpoint; its records are not signed by any given key",
	}
	for name, altered := range map[string][]byte{
		"altered":  bytes.Replace(data, []byte("cust-001"), []byte("cust-002"), 1),
		"removed":  bytes.Replace(data, data[:bytes.IndexByte(data, '\n')+1], nil, 1),
		"inserted": append([]byte(`{"event_id":"x","kind":"request.admitted"}`+"\n"), data...),
	} {
		if bytes.Equal(altered, data) {
			t.Fatalf("%s: the fixture did not change the file", name)
		}
		if err := os.WriteFile(target, altered, 0o600); err != nil {
			t.Fatal(err)
		}
		if report, err := VerifyChain(files, keys); err != nil ||
			!slices.ContainsFunc(report.Problems, func(p string) bool { return strings.Contains(p, want[name]) }) {
			t.Errorf("%s record not found: %+v %v", name, report, err)
		}
	}
}

func TestCheckpointSnapshotOwnsFields(t *testing.T) {
	t.Parallel()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, signer := range map[string]Signer{
		"unsigned": nil,
		"signed": func(message []byte) (string, []byte, error) {
			return "k1", ed25519.Sign(private, message), nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.log")
			a := OpenAudit(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: 1, Append: true, Signer: signer})
			t.Cleanup(func() {
				if err := a.Close(context.Background()); err != nil {
					t.Error(err)
				}
			})
			if cp := a.Checkpoint(); cp != nil {
				t.Fatalf("checkpoint before any signed write: %+v", cp)
			}
			if err := a.Commit(context.Background(), Event{Kind: "request.admitted", RequestID: "r"}); err != nil {
				t.Fatal(err)
			}
			if err := a.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
			cp := a.Checkpoint()
			if signer == nil {
				if cp != nil {
					t.Fatalf("unsigned log published a checkpoint: %+v", cp)
				}
				return
			}
			if cp == nil {
				t.Fatal("signed clean stop did not publish its checkpoint")
			}
			want := *cp
			cp.Boot += "changed"
			cp.SHA256 += "changed"
			cp.Kid += "changed"
			cp.Signature += "changed"
			cp.Time = cp.Time.Add(CheckpointInterval)
			got := a.Checkpoint()
			if got == nil || got.Boot != want.Boot || got.SHA256 != want.SHA256 || got.Kid != want.Kid || got.Signature != want.Signature || !got.Time.Equal(want.Time) {
				t.Fatalf("checkpoint changed through a returned snapshot: got %+v, want %+v", got, want)
			}
			if report, err := VerifyChain([]string{path}, map[string]crypto.PublicKey{"k1": public}); err != nil || !report.Valid() || report.Checkpoints == 0 {
				t.Fatalf("checkpoint was not backed by the signed log: %+v, %v", report, err)
			}
		})
	}
}
