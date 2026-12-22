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
	// MaxTrustValue bounds the issuer and audience: both are short names or
	// URLs, and RFC 7519 sets no bound of its own.
	MaxTrustValue = 256
	// MaxRSABits is the largest key common tools generate; verification
	// cost grows with the key, so larger keys would slow every request.
	MaxRSABits = 8192
	// MaxNumericDate is 9999-12-31T23:59:59Z, so every accepted time claim
	// converts to a time.Time without overflow.
	MaxNumericDate = 253402300799
	// MinRSABits is the smallest standard RSA key size, and the default of
	// min_rsa_bits.
	MinRSABits = 2048
)
