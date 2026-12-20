// The gateway's own request rules, re-exported so Fetch's built-in
// protection answers a request as the gateway does.

package policy

import (
	"net/http"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	document "github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// CanonicalPath is the gateway's own rule for the single path
// interpretation used in matching and forwarding, which Fetch's built-in
// protection uses. An encoding whose meaning could differ between the
// gateway and an upstream is rejected rather than normalised.
func CanonicalPath(r *http.Request) (string, bool) { return compile.CanonicalPath(r) }

// DecodeJSON is the gateway's own rule for bounded decoding of exactly one
// JSON value, which Fetch's built-in protection uses. It returns the value,
// or the rejection reason.
func DecodeJSON(data []byte) (any, string) { return document.DecodeJSON(data) }

// IsJSONMedia is the gateway's own rule for a request's Content-Type
// fields selecting the JSON body check, which Fetch's built-in protection
// uses.
func IsJSONMedia(fields []string) bool { return document.IsJSONMedia(fields) }

// Nominated is the gateway's own rule for a checked field named in a
// Connection field, which Fetch's built-in protection uses: a header that
// declared reports, or Content-Type when body is true; a nil declared
// reports no header.
func Nominated(header http.Header, declared func(name string) bool, body bool) bool {
	return document.Nominated(header, declared, body)
}

const (
	// MaxTokenBytes is the gateway's own bound on a bearer token's size,
	// which Fetch's built-in protection uses.
	MaxTokenBytes = document.MaxTokenBytes
	// DefaultClockSkew is the gateway's own default leeway on a token's
	// validity times, which Fetch's built-in protection uses.
	DefaultClockSkew = document.DefaultClockSkew
)
