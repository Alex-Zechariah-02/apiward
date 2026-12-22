// Media type checks on a request's Content-Type fields.

package policy

import (
	"mime"
	"strings"
)

// IsJSONMedia accepts exactly one Content-Type field naming
// application/json, optionally with the parameter charset=utf-8.
func IsJSONMedia(fields []string) bool {
	if len(fields) != 1 {
		return false
	}
	mediaType, params, err := mime.ParseMediaType(fields[0])
	if err != nil || mediaType != "application/json" {
		return false
	}
	for name, value := range params {
		if name != "charset" || !strings.EqualFold(value, "utf-8") {
			return false
		}
	}
	return true
}

// IdentityCoded accepts no Content-Encoding field or one naming only
// identity: the body is checked as the bytes received, so a coded one would
// be checked as something other than what the upstream decodes (RFC 9110
// section 15.5.16).
func IdentityCoded(fields []string) bool {
	return len(fields) == 0 || len(fields) == 1 && strings.EqualFold(strings.TrimSpace(fields[0]), "identity")
}
