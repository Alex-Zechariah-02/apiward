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

// IsSubjectID is the gateway's own rule for a subject identifier, which
// Fetch's built-in protection uses.
func IsSubjectID(id string) bool { return document.IsSubjectID(id) }

// IsID is the gateway's own rule for a role ID and for the ID of a loaded
// key, which Fetch's built-in protection uses.
func IsID(id string) bool { return document.CheckID(id, "") == nil }

// HasLoneSurrogate is the gateway's own test for a lone surrogate escape in
// a JSON document, which Fetch's built-in protection uses.
func HasLoneSurrogate(data []byte) bool { return document.HasLoneSurrogate(data) }

// IdentityCoded is the gateway's own rule for a request's Content-Encoding
// fields, which Fetch's built-in protection uses.
func IdentityCoded(fields []string) bool { return document.IdentityCoded(fields) }

const (
	// MaxTokenBytes is the gateway's own bound on a bearer token's size,
	// which Fetch's built-in protection uses.
	MaxTokenBytes = document.MaxTokenBytes
	// DefaultClockSkew is the gateway's own default leeway on a token's
	// validity times, which Fetch's built-in protection uses.
	DefaultClockSkew = document.DefaultClockSkew
	// MaxSubjectLength is the gateway's own bound on a subject
	// identifier's length, which Fetch's built-in protection uses.
	MaxSubjectLength = document.MaxSubjectLength
	// MaxIDLength is the gateway's own bound on an identifier's length,
	// which Fetch's built-in protection uses.
	MaxIDLength = document.MaxIDLength
	// MaxTokenRoles is the gateway's own bound on a token's roles, which
	// Fetch's built-in protection uses.
	MaxTokenRoles = document.MaxTokenRoles
	// MaxTrustValue is the gateway's own bound on an issuer, an audience and
	// a token header's key ID, which Fetch's built-in protection uses.
	MaxTrustValue = document.MaxTrustValue
	// MaxNumericDate is the gateway's own bound on a NumericDate claim,
	// which Fetch's built-in protection uses.
	MaxNumericDate = document.MaxNumericDate
	// MinRSABits is the gateway's own smallest accepted RSA key size, which
	// Fetch's built-in protection uses.
	MinRSABits = document.MinRSABits
	// MaxRSABits is the gateway's own largest accepted RSA key size, which
	// Fetch's built-in protection uses.
	MaxRSABits = document.MaxRSABits
	// MaxJSONDepth is the gateway's own bound on JSON nesting, which Fetch's
	// built-in protection uses.
	MaxJSONDepth = document.MaxJSONDepth
	// DefaultRateCounters is the gateway's own default rate-counter
	// capacity, which Fetch's built-in protection uses.
	DefaultRateCounters = document.DefaultRateCounters
	// GatewayPrefix starts the name of each identity header, which only the
	// gateway sets; Fetch's built-in protection uses it.
	GatewayPrefix = document.GatewayPrefix
	// SubjectHeader is the gateway-owned verified-subject header, which
	// Fetch's built-in protection uses.
	SubjectHeader = document.SubjectHeader
	// RolesHeader is the gateway-owned verified-roles header, which Fetch's
	// built-in protection uses.
	RolesHeader = document.RolesHeader
	// GenerationHeader is the gateway-owned generation header, which Fetch's
	// built-in protection uses.
	GenerationHeader = document.GenerationHeader
	// AssertionHeader is the gateway-owned assertion header, which Fetch's
	// built-in protection uses.
	AssertionHeader = document.AssertionHeader
)
