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
