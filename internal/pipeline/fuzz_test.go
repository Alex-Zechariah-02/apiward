// Fuzzing of token verification, the first reader of every caller's
// credential.

package pipeline

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

// FuzzVerify checks that verification never panics and accepts a token only
// if its signed part is exactly that of a token the trusted issuer signed:
// the fuzzer has no key, so any other accepted input is a forgery.
func FuzzVerify(f *testing.F) {
	v := testVerifier(f)
	valid := issuer.Token(f, claimsAt(nil))
	signed := valid[:strings.LastIndex(valid, ".")]
	header, payload, _ := strings.Cut(signed, ".")
	for _, seed := range []string{
		valid, signed + ".", signed, header + "." + payload + "." + payload, header + ".e30." + valid[len(signed)+1:],
		rs256HeaderOverHMAC(payload), "a.b.c", "..", "", "eyJhbGciOiJub25lIn0.e30.",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, token string) {
		verified, reason := v.verify(token, fixedNow)
		if reason != "" {
			if verified.subject != "" {
				t.Fatalf("refused with %q but returned subject %q", reason, verified.subject)
			}
			return
		}
		end := strings.LastIndex(token, ".")
		if end < 0 || token[:end] != signed {
			t.Fatal("accepted a token the issuer did not sign")
		}
		signature, err := base64.RawURLEncoding.DecodeString(token[end+1:])
		if err != nil {
			t.Fatal("accepted a token whose signature does not decode")
		}
		digest := sha256.Sum256([]byte(token[:end]))
		if rsa.VerifyPKCS1v15(&issuer.Key().PublicKey, crypto.SHA256, digest[:], signature) != nil {
			t.Fatal("accepted a token whose signature does not verify")
		}
	})
}
