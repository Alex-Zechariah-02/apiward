// Hop-by-hop and untrusted header removal.

package pipeline

import (
	"net/http"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
)

// StripUntrusted removes headers that only the gateway may set, and the
// client credential, which upstreams do not receive. It also removes every
// header whose name holds '_' or '.': an upstream that maps header names to
// CGI-style variables folds those characters and '-' alike, so such a name
// could stand in for another header, a gateway header included. No header
// schema may declare such a name.
func StripUntrusted(header http.Header) {
	for name := range header {
		if compile.IsGatewayHeader(name) || strings.ContainsAny(name, "_.") {
			delete(header, name)
		}
	}
	header.Del("Authorization")
}
