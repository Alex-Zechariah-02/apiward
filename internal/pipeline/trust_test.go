// Trust settings: clock skew, the smallest RSA key, key sizes reported,
// counters kept across a reload only for the same key, and the identity key
// size message.

package pipeline

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/internal/issuertest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// keyFile writes the public key of signer to a new file and returns its path.
func keyFile(t *testing.T, signer *issuertest.Issuer) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, signer.PublicPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTrustSettings(t *testing.T) {
	file := keyFile(t, issuer)
	trust := func(skew *string, bits *int) TrustConfig {
		c := testTrust(issuertest.Name, issuertest.Audience, file)
		c.ClockSkew, c.MinRSABits = skew, bits
		return c
	}
	text := func(s string) *string { return &s }
	number := func(n int) *int { return &n }
	for _, tc := range []struct {
		name   string
		config TrustConfig
	}{
		{"negative skew", trust(text("-1s"), nil)},
		{"skew above the maximum", trust(text("301s"), nil)},
		{"skew not a duration", trust(text("60"), nil)},
		{"key size not allowed", trust(nil, number(1024))},
		{"key size between the allowed", trust(nil, number(2560))},
		{"2,048-bit key under a 3,072-bit minimum", trust(nil, number(3072))},
	} {
		if _, err := LoadVerifier(tc.config); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
	v, err := LoadVerifier(trust(nil, number(2048)))
	if err != nil || v.skew != policy.DefaultClockSkew || len(v.Keys()) != 1 || v.Keys()[0].Bits != 2048 {
		t.Fatalf("defaults: %v, skew %v, keys %+v", err, v.skew, v.Keys())
	}
	if v, err := LoadVerifier(trust(text("5m"), nil)); err != nil || v.skew != MaxClockSkew {
		t.Fatalf("maximum skew: %v", err)
	}
}

// The leeway widens both validity times by exactly the configured skew.
func TestClockSkew(t *testing.T) {
	c := testTrust(issuertest.Name, issuertest.Audience, keyFile(t, issuer))
	skew := "60s"
	c.ClockSkew = &skew
	v, err := LoadVerifier(c)
	if err != nil {
		t.Fatal(err)
	}
	now := fixedNow.Unix()
	for _, tc := range []struct {
		name   string
		claims map[string]any
		reason string
	}{
		{"expired within the skew", claimsAt(map[string]any{"exp": now - 59}), ""},
		{"expired by the skew", claimsAt(map[string]any{"exp": now - 60}), "expired"},
		{"not yet valid within the skew", claimsAt(map[string]any{"nbf": now + 60}), ""},
		{"not yet valid past the skew", claimsAt(map[string]any{"nbf": now + 61}), "not_yet_valid"},
	} {
		if _, reason := v.verify(issuer.Token(t, tc.claims), fixedNow); reason != tc.reason {
			t.Errorf("%s: reason %q, want %q", tc.name, reason, tc.reason)
		}
	}
}

// A reload keeps a key's count only when its ID and material are unchanged.
func TestAdoptUses(t *testing.T) {
	first, other := keyFile(t, issuer), keyFile(t, issuertest.New(2048))
	load := func(file string) *Verifier {
		v, err := LoadVerifier(testTrust(issuertest.Name, issuertest.Audience, file))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	previous := load(first)
	if _, reason := previous.verify(issuer.Token(t, claimsAt(nil)), fixedNow); reason != "" {
		t.Fatal(reason)
	}
	same, replaced := load(first), load(other)
	same.AdoptUses(previous)
	replaced.AdoptUses(previous)
	kept, _ := same.Use("test-a").Read()
	fresh, _ := replaced.Use("test-a").Read()
	if kept != 1 || fresh != 0 {
		t.Fatalf("counts: same key %d, new key under the same ID %d", kept, fresh)
	}
}

// fixedPublicKey is a public key whose private half was never kept, and
// fixedFingerprint identifies it as key "a": the hex SHA-256 of "a:sha256:", the
// hex SHA-256 of the key's DER bytes and a line feed, computed outside the gateway.
const fixedPublicKey = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAn1SvH7EJpgI3wReqkRy5
HsGl5T8jSZU4zE2hjy21lShJ8Gli6iClNSpkDYFMawzxK7f3GKai/7VaV2KzMdqR
nWTLOe/Kplkf/OSO4NZx19+wK6N0MkvbcGlLnFKzH9jxN3x9Fc1ar5IGrOPZbs2b
shOI5ZLhUgyfbe870ScqxtQNzB4BXKwGizJdF9taSuSzY87XbKirXQw0unYWM3fg
zoiGdmPbrCHilaYB6mR0ue7M9IKJkqA9gIRvILk4KiyaBrLmZLc/o3m6vQaf1qix
tunxNJwt/kz77Gis4R9t/KIJ/BNykO0T3+lxvKF6XrPnT2NkPT399e15mIIWdmp8
eQIDAQAB
-----END PUBLIC KEY-----
`

const fixedFingerprint = "3e13fff68a1d4053fa34204ceffd567cf7645e81ebc22c52916900c34e8f6adb"

// The fingerprint identifies the set of key IDs and keys, in whatever order the
// configuration lists them.
func TestFingerprintNamesTheKeySet(t *testing.T) {
	t.Parallel()
	first, second := keyFile(t, issuer), keyFile(t, issuertest.New(2048))
	identify := func(keys ...VerificationKey) string {
		v, err := LoadVerifier(TrustConfig{Issuer: issuertest.Name, Audience: issuertest.Audience, Keys: keys})
		if err != nil {
			t.Fatal(err)
		}
		return v.Fingerprint()
	}
	fixed := filepath.Join(t.TempDir(), "fixed.pem")
	if err := os.WriteFile(fixed, []byte(fixedPublicKey), 0o600); err != nil {
		t.Fatal(err)
	}
	// Another value for the same key would report a change of keys after an upgrade.
	if got := identify(VerificationKey{Kid: "a", PublicKeyFile: fixed}); got != fixedFingerprint {
		t.Errorf("the fixed key: %s, want %s", got, fixedFingerprint)
	}
	want := identify(VerificationKey{Kid: "a", PublicKeyFile: first}, VerificationKey{Kid: "b", PublicKeyFile: second})
	if got := identify(VerificationKey{Kid: "b", PublicKeyFile: second}, VerificationKey{Kid: "a", PublicKeyFile: first}); got != want {
		t.Errorf("the same keys in another order: %s, want %s", got, want)
	}
	if got := identify(VerificationKey{Kid: "a", PublicKeyFile: first}, VerificationKey{Kid: "c", PublicKeyFile: second}); got == want {
		t.Error("another key ID has the same fingerprint")
	}
	if got := identify(VerificationKey{Kid: "a", PublicKeyFile: first}, VerificationKey{Kid: "b", PublicKeyFile: first}); got == want {
		t.Error("another key has the same fingerprint")
	}
}

// An identity key file over the size bound is reported as too large, not as
// a malformed key.
func TestSignerFileSize(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "identity.pem")
	data := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), make([]byte, 64<<10)...)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(path); !errors.Is(err, filecheck.ErrTooLarge) {
		t.Fatalf("over-size key: %v", err)
	}
	if err := os.WriteFile(path, data[:len(data)-64<<10], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(path); err != nil {
		t.Fatalf("valid key: %v", err)
	}
}

// A key's last use never moves back: a verification that finishes after a
// later one keeps the later time.
func TestKeyLastUseOnlyMovesForward(t *testing.T) {
	v, err := LoadVerifier(testTrust(issuertest.Name, issuertest.Audience, keyFile(t, issuer)))
	if err != nil {
		t.Fatal(err)
	}
	token := issuer.Token(t, claimsAt(nil))
	later := fixedNow.Add(time.Second)
	for _, at := range []time.Time{later, fixedNow} {
		if _, reason := v.verify(token, at); reason != "" {
			t.Fatal(reason)
		}
	}
	if _, got := v.Use("test-a").Read(); got != later.UnixNano() {
		t.Fatalf("last use %d, want %d", got, later.UnixNano())
	}
}
