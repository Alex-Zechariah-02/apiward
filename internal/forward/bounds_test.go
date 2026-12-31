// Forward bounds checked at their exact values: pinned roots per file, TLS
// profiles, and the size of a PEM file.

package forward

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

// A file of exactly maxPinned certificates loads; one more is refused.
func TestPinnedRootsAtBound(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var full, atBound []byte
	for i := range maxPinned + 1 {
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: fmt.Sprintf("root %d", i)},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		full = append(full, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		if i == maxPinned-1 {
			atBound = append([]byte{}, full...)
		}
	}
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		data []byte
		want error
	}{{"at-bound.pem", atBound, nil}, {"over-bound.pem", full, errRootCount}} {
		path := filepath.Join(dir, tc.name)
		if err := os.WriteFile(path, tc.data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadRoots(path); !errors.Is(err, tc.want) || (err == nil) != (tc.want == nil) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

// newPair returns the PEM files of a certificate and its key.
func newPair(t *testing.T) (certificate, secret []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
}

// damage returns block with one unreadable character in its middle.
func damage(block []byte) []byte {
	damaged := slices.Clone(block)
	damaged[len(damaged)/2] = '!'
	return damaged
}

// A certificate or key file with a damaged block is refused: the gateway would send a
// chain that is too short, and only its clients would see it.
func TestPairRefusesADamagedBlock(t *testing.T) {
	good, secret := newPair(t)
	dir := t.TempDir()
	certificateFile, keyFile := filepath.Join(dir, "chain.pem"), filepath.Join(dir, "key.pem")
	for name, tc := range map[string]struct {
		chain, key []byte
		loads      bool
	}{
		"a whole chain":                {slices.Concat(good, []byte("comment\n"), good), secret, true},
		"a whole key in the chain":     {slices.Concat(good, secret), secret, true},
		"a damaged later certificate":  {slices.Concat(good, damage(good)), secret, false},
		"a damaged first certificate":  {slices.Concat(damage(good), good), secret, false},
		"a damaged key before the key": {good, slices.Concat(damage(secret), secret), false},
	} {
		if err := errors.Join(os.WriteFile(certificateFile, tc.chain, 0o600), os.WriteFile(keyFile, tc.key, 0o600)); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadCertificate(certificateFile, keyFile); (err == nil) != tc.loads {
			t.Errorf("%s: %v, want it loaded: %t", name, err, tc.loads)
		}
	}
}

// A CA file with a damaged block is refused, never loaded short, wherever the block stands.
func TestRootsRefuseADamagedLaterBlock(t *testing.T) {
	good, _ := newPair(t)
	damaged := damage(good)
	path := filepath.Join(t.TempDir(), "roots.pem")
	for name, tc := range map[string]struct {
		file  []byte
		loads bool
	}{
		"two whole blocks":      {slices.Concat(good, []byte("comment\n"), good), true},
		"a cut later block":     {append(slices.Clone(good), "-----BEGIN CERTIFICATE-----\n!!!\n"...), false},
		"a damaged later block": {slices.Concat(good, damaged), false},
		"a damaged first block": {slices.Concat(damaged, good), false},
		"a damaged one between": {slices.Concat(good, damaged, good), false},
	} {
		if err := os.WriteFile(path, tc.file, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadRoots(path); (err == nil) != tc.loads {
			t.Errorf("%s: %v, want it loaded: %t", name, err, tc.loads)
		}
	}
}

// Exactly MaxProfiles TLS profiles load; one more is refused.
func TestProfilesAtBound(t *testing.T) {
	settings := make([]ProfileSettings, MaxProfiles+1)
	for i := range settings {
		settings[i].ID = fmt.Sprintf("p%d", i)
	}
	if _, err := LoadNetwork(false, settings[:MaxProfiles], 0); err != nil {
		t.Fatalf("%d profiles: %v", MaxProfiles, err)
	}
	if _, err := LoadNetwork(false, settings, 0); err == nil {
		t.Fatalf("%d profiles were loaded", len(settings))
	}
}

// A PEM file of exactly maxPEMBytes is read; one byte more is refused.
func TestPEMFileAtBound(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		size int
		want error
	}{{maxPEMBytes, nil}, {maxPEMBytes + 1, filecheck.ErrTooLarge}} {
		path := filepath.Join(dir, fmt.Sprintf("%d.pem", tc.size))
		if err := os.WriteFile(path, make([]byte, tc.size), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadPEM(path, nil); !errors.Is(err, tc.want) || (err == nil) != (tc.want == nil) {
			t.Errorf("%d bytes: %v, want %v", tc.size, err, tc.want)
		}
	}
}
