// Discloses finds the test's key in a refusal's text and ignores the
// letters a random key ID happens to share with DER's base64 prefix.

package issuertest

import (
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func TestDisclosesTheWrittenKeyOnly(t *testing.T) {
	der, err := x509.MarshalPKCS8PrivateKey(New(2048).Key())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "\n")
	cases := []struct {
		name, text string
		want       bool
	}{
		{"key ID holding MII", `{"msg":"identity assertion","kid":"CdKNlerrkEMII_-rtOEo-BG5lBf5yt3772MddMph0M8"}`, false},
		{"PEM header", "error: -----BEGIN PRIVATE KEY-----", true},
		{"one body line", "error: unexpected " + lines[3], true},
		{"another key's line", "error: " + strings.Repeat("M", pemLine), false},
	}
	for _, c := range cases {
		if got := Discloses(c.text, der); got != c.want {
			t.Errorf("%s: Discloses = %v, want %v", c.name, got, c.want)
		}
	}
}
