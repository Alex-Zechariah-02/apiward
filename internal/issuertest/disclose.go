// The leak check of tests that show a refusal's text: it looks for the
// private key the test wrote, not for any text a random key ID can hold.

package issuertest

import (
	"encoding/pem"
	"strings"
)

// pemLine is the length of every full line of an encoding/pem body.
const pemLine = 64

// Discloses reports whether text holds a PEM private key header or a full
// line of the base64 body of the private key der.
func Discloses(text string, der []byte) bool {
	if strings.Contains(text, "PRIVATE KEY") {
		return true
	}
	body := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	for line := range strings.SplitSeq(string(body), "\n") {
		if len(line) == pemLine && strings.Contains(text, line) {
			return true
		}
	}
	return false
}
