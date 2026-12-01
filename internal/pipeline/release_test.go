// An upstream's in-flight entry leaves with its last request, and the
// retiring identity key file passes the same exact-PEM check as the active
// verification key.

package pipeline

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestUpstreamEntryLeavesWithItsLastRequest(t *testing.T) {
	s := upstreamSlots{max: 2}
	for i, want := range []bool{true, true, false} {
		if got := s.take("a"); got != want {
			t.Fatalf("take %d = %v, want %v", i+1, got, want)
		}
	}
	s.release("a")
	if !s.take("a") {
		t.Fatal("a released place was not given again")
	}
	s.release("a")
	s.release("a")
	if len(s.counts) != 0 {
		t.Fatalf("entries left after the last request: %v", s.counts)
	}
}

func TestRetiringKeyRefusesLeadingText(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := newSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	dir := t.TempDir()
	for name, data := range map[string][]byte{"plain.pem": block, "noted.pem": append([]byte("note\n"), block...)} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := signer.WithRetiringKey(path)
		if (err == nil) != (name == "plain.pem") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
