// Trust material validation.

package pipeline

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/issuertest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// The gateway accepts only a single RSA public key of adequate size, and
// refuses to run with anything else, including the issuer's private key.
func TestTrustMaterialValidation(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	smallDER, err := x509.MarshalPKIXPublicKey(&small.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(issuer.Key())
	if err != nil {
		t.Fatal(err)
	}
	pkcs1DER := x509.MarshalPKCS1PrivateKey(issuer.Key())
	public := issuer.PublicPEM()

	valid := write("valid.pem", public)
	cases := []struct {
		name   string
		config TrustConfig
	}{
		{"missing file", testTrust(issuertest.Name, issuertest.Audience, filepath.Join(dir, "absent.pem"))},
		{"empty file", testTrust(issuertest.Name, issuertest.Audience, write("empty.pem", nil))},
		{"not PEM", testTrust(issuertest.Name, issuertest.Audience, write("garbage.pem", []byte("not a key")))},
		{"corrupted key", testTrust(issuertest.Name, issuertest.Audience, write("corrupt.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("corrupt")})))},
		{"PKCS#8 private key", testTrust(issuertest.Name, issuertest.Audience, write("private.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})))},
		{"PKCS#1 private key", testTrust(issuertest.Name, issuertest.Audience, write("rsa-private.pem", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: pkcs1DER})))},
		{"PKCS#1 public key block", testTrust(issuertest.Name, issuertest.Audience, write("pkcs1.pem", pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&issuer.Key().PublicKey)})))},
		{"EC key", testTrust(issuertest.Name, issuertest.Audience, write("ec.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecDER})))},
		{"1024-bit RSA key", testTrust(issuertest.Name, issuertest.Audience, write("small.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: smallDER})))},
		{"two keys in one PEM file", testTrust(issuertest.Name, issuertest.Audience, write("two.pem", append(append([]byte{}, public...), issuertest.New(2048).PublicPEM()...)))},
		{"key followed by its private key", testTrust(issuertest.Name, issuertest.Audience, write("pair.pem", append(append([]byte{}, public...), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})...)))},
		{"a damaged key before the key", testTrust(issuertest.Name, issuertest.Audience, write("damaged.pem", append(bytes.Replace(public, []byte("M"), []byte("!"), 1), public...)))},
		{"text before the key", testTrust(issuertest.Name, issuertest.Audience, write("leading.pem", append([]byte("comment\n"), public...)))},
		{"text after the key", testTrust(issuertest.Name, issuertest.Audience, write("trailing.pem", append(append([]byte{}, public...), "comment\n"...)))},
		{"PEM headers", testTrust(issuertest.Name, issuertest.Audience, write("headers.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: publicDER(t)})))},
		{"oversize file", testTrust(issuertest.Name, issuertest.Audience, write("big.pem", append(append([]byte{}, public...), make([]byte, 64<<10)...)))},
		{"no key file configured", testTrust(issuertest.Name, issuertest.Audience, "")},
		{"no issuer", testTrust("", issuertest.Audience, valid)},
		{"no audience", testTrust(issuertest.Name, "", valid)},
		{"issuer with a space", testTrust("issuer one", issuertest.Audience, valid)},
		{"overlong audience", testTrust(issuertest.Name, strings.Repeat("a", policy.MaxTrustValue+1), valid)},
	}
	for _, tc := range cases {
		if v, err := LoadVerifier(tc.config); err == nil {
			t.Errorf("%s: accepted (key %s)", tc.name, v.fingerprint)
		} else if diagnostic := err.Error(); strings.Contains(diagnostic, "PRIVATE") || issuertest.Discloses(diagnostic, privateDER) || issuertest.Discloses(diagnostic, pkcs1DER) {
			t.Errorf("%s: error discloses key material", tc.name)
		}
	}

	v, err := LoadVerifier(testTrust(issuertest.Name, issuertest.Audience, valid))
	if err != nil {
		t.Fatalf("valid trust configuration rejected: %v", err)
	}
	sum := sha256.Sum256(publicDER(t))
	if len(v.info) != 1 || v.info[0].Kid != "test-a" || v.info[0].Fingerprint != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("key metadata %+v, want kid and SHA-256 of the key's SubjectPublicKeyInfo", v.info)
	}
}
