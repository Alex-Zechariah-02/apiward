// Field names a request's Connection fields nominate, and the rule that
// refuses a checked field among them.

package policy

import (
	"net/http"
	"strings"
)

const (
	// GatewayPrefix starts the name of each header below: a client's copy is
	// removed at ingress.
	GatewayPrefix = "X-Gateway-"
	// SubjectHeader is the gateway-owned verified-subject header.
	SubjectHeader = "X-Gateway-Subject"
	// RolesHeader is the gateway-owned verified-roles header.
	RolesHeader = "X-Gateway-Roles"
	// GenerationHeader is the gateway-owned generation header.
	GenerationHeader = "X-Gateway-Generation"
	// AssertionHeader carries the assertion; like every X-Gateway- header a
	// client's copy is removed at ingress.
	AssertionHeader = "X-Gateway-Assertion"
)

// ConnectionNames returns, in canonical form, the field names that the
// Connection fields of header nominate; the reverse proxy removes each of
// them before forwarding (RFC 9110, section 7.6.1). It reads every field line
// and every comma-separated element, ignoring empty ones. Trimming white space
// here covers at least what the proxy trims, so no name the proxy removes is
// missed. An element that is not a field name, such as a quoted one, comes
// back unchanged and matches no field, as it removes none at the proxy.
func ConnectionNames(header http.Header) []string {
	var names []string
	for _, value := range header.Values("Connection") {
		for element := range strings.SplitSeq(value, ",") {
			if name := strings.TrimSpace(element); name != "" {
				names = append(names, http.CanonicalHeaderKey(name))
			}
		}
	}
	return names
}

// Nominated reports whether the Connection fields of header nominate a
// checked field, one declared reports or the media type while body holds:
// the proxy removes every nominated field, so a checked field named there
// would not reach the upstream as it was checked. A nil declared reports
// no header.
func Nominated(header http.Header, declared func(name string) bool, body bool) bool {
	for _, name := range ConnectionNames(header) {
		declaredHeader := declared != nil && declared(name)
		mediaType := body && name == "Content-Type"
		if declaredHeader || mediaType {
			return true
		}
	}
	return false
}
