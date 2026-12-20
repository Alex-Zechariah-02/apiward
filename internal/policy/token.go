// Bearer token bounds: token size and the default clock skew.

package policy

import "time"

const (
	// MaxTokenBytes bounds a bearer token before it is decoded: 4 KiB is
	// the cookie size RFC 6265 requires browsers to hold, which issuers keep
	// tokens within; a Fetch token is under 1 KiB.
	MaxTokenBytes = 4096
	// DefaultClockSkew is the leeway on "exp" and "nbf" when none is set,
	// Envoy's default.
	DefaultClockSkew = 60 * time.Second
)
