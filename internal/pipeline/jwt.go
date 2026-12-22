// Bearer token extraction and RS256 JWT verification, and the per-key
// counters a verification updates and a reload carries over.

package pipeline

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/go-jose/go-jose/v4"
	josejson "github.com/go-jose/go-jose/v4/json"
)

const (
	malformedBearer   = "malformed_credential" // #nosec G101 -- a refusal reason code, not a credential
	unsupportedHeader = "unsupported_header"
	invalidClaims     = "invalid_claims"
	wrongAudience     = "wrong_audience"
)

// verifiedToken is constructed only after signature and claim checks succeed.
// Its asserted roles still need filtering through the captured policy.
type verifiedToken struct {
	subject string
	roles   []string
}

// bearerToken extracts the token from the request's Authorization fields.
// Exactly one field of the form "Bearer <token>" is accepted. Anything else,
// including a repeated field, is ambiguous and refused rather than
// interpreted. It returns the token, or the refusal reason.
func bearerToken(fields []string) (string, string) {
	if len(fields) == 0 {
		return "", "missing_credential"
	}
	if len(fields) > 1 {
		return "", malformedBearer
	}
	scheme, token, found := strings.Cut(fields[0], " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || !isCompactToken(token) {
		return "", malformedBearer
	}
	return token, ""
}

// isCompactToken accepts a bounded string of three non-empty base64url
// segments separated by dots.
func isCompactToken(token string) bool {
	if len(token) > policy.MaxTokenBytes {
		return false
	}
	dots, start := 0, 0 // start: index where the current segment begins
	for i := 0; i < len(token); i++ {
		c := token[i]
		if c == '.' {
			if i == start || dots == 2 {
				return false
			}
			dots, start = dots+1, i+1
			continue
		}
		alphanumeric := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !alphanumeric && c != '-' && c != '_' {
			return false
		}
	}
	return dots == 2 && start < len(token)
}

// verify checks a compact token at the given time and returns its subject,
// or the refusal reason. Nothing in the token is trusted until the signature
// has been verified with the configured key; the header is inspected before
// that only to refuse it.
func (v *Verifier) verify(token string, now time.Time) (verifiedToken, string) {
	if !isCompactToken(token) {
		return verifiedToken{}, malformedBearer
	}
	header, rest, _ := strings.Cut(token, ".")
	body, sealed, _ := strings.Cut(rest, ".")
	kid, reason := checkHeader(header)
	if reason != "" {
		return verifiedToken{}, reason
	}
	entry := v.entries[kid]
	if entry == nil {
		return verifiedToken{}, "unknown_kid"
	}
	payload, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return verifiedToken{}, malformedBearer
	}
	signature, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return verifiedToken{}, malformedBearer
	}
	// RS256 is RSASSA-PKCS1-v1_5 with SHA-256 over the encoded header, a dot
	// and the encoded payload (RFC 7515 section 5.2, RFC 7518 section 3.3);
	// the header was checked to name exactly that algorithm.
	digest := sha256.Sum256([]byte(token[:len(header)+1+len(body)]))
	if rsa.VerifyPKCS1v15(entry.key, crypto.SHA256, digest[:], signature) != nil {
		return verifiedToken{}, "invalid_signature"
	}
	verified, reason := v.checkClaims(payload, now)
	if reason == "" {
		entry.use.seen(now.UnixNano())
		entry.use.verified.Add(1)
	}
	return verified, reason
}

// loadedKey pairs a trusted key with the counters verify updates.
type loadedKey struct {
	key *rsa.PublicKey
	use KeyUse
}

// Use returns the counters of one key, or nil for a key not loaded.
func (v *Verifier) Use(kid string) *KeyUse {
	entry := v.entries[kid]
	if entry == nil {
		return nil
	}
	return &entry.use
}

// AdoptUses gives v the counters of the keys it shares with previous, before
// v is published, so a reload keeps their counts. A key is shared when both
// its ID and its material match: an ID reused for a new key starts at zero.
func (v *Verifier) AdoptUses(previous *Verifier) {
	kept := map[KeyInfo]bool{}
	for _, info := range previous.info {
		kept[KeyInfo{Kid: info.Kid, Fingerprint: info.Fingerprint}] = true
	}
	for _, info := range v.info {
		if old := previous.entries[info.Kid]; old != nil && kept[KeyInfo{Kid: info.Kid, Fingerprint: info.Fingerprint}] {
			v.entries[info.Kid] = old
		}
	}
}

// checkHeader allows only the members "alg" (exactly RS256), "typ" (JWT) and
// "kid" (required). The key ID selects only a configured key; members that name or
// carry a key, such as "jku", "x5u", "x5c" or "jwk", or that add processing
// rules, such as "crit", refuse the token. go-jose's JSON decoder rejects
// repeated member names at any depth and matches names case-sensitively, so
// it reads the header exactly as the signature library does. It returns the
// key ID, or the refusal reason.
func checkHeader(segment string) (string, string) {
	data, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return "", malformedBearer
	}
	var header map[string]any
	if err := josejson.Unmarshal(data, &header); err != nil || header == nil {
		return "", malformedBearer
	}
	if alg, ok := header["alg"].(string); !ok || alg != string(jose.RS256) {
		return "", unsupportedHeader
	}
	kid, ok := header["kid"].(string)
	if !ok || !isTrustValue(kid) {
		return "", unsupportedHeader
	}
	for name, value := range header {
		switch name {
		case "alg", "kid":
		case "typ":
			if typ, ok := value.(string); !ok || !strings.EqualFold(typ, "JWT") {
				return "", unsupportedHeader
			}
		default:
			return "", unsupportedHeader
		}
	}
	return kid, ""
}

// checkClaims applies the claim profile to a verified payload. A repeated
// member name anywhere refuses the token. Roles are assertions by the verified
// issuer, never policy permissions.
func (v *Verifier) checkClaims(payload []byte, now time.Time) (verifiedToken, string) {
	var claims map[string]any
	if err := josejson.Unmarshal(payload, &claims); err != nil || claims == nil {
		return verifiedToken{}, invalidClaims
	}

	subject, ok := claims["sub"].(string)
	if !ok || !policy.IsSubjectID(subject) {
		return verifiedToken{}, invalidClaims
	}
	expires, ok := numericDate(claims["exp"])
	if !ok {
		return verifiedToken{}, invalidClaims
	}
	var notBefore time.Time
	if value, present := claims["nbf"]; present {
		if notBefore, ok = numericDate(value); !ok {
			return verifiedToken{}, invalidClaims
		}
	}

	issuer, ok := claims["iss"].(string)
	if !ok {
		return verifiedToken{}, invalidClaims
	}
	if issuer != v.issuer {
		return verifiedToken{}, "wrong_issuer"
	}
	if reason := v.checkAudience(claims["aud"]); reason != "" {
		return verifiedToken{}, reason
	}
	roles := []string{}
	if value, present := claims["roles"]; present {
		items, ok := value.([]any)
		if !ok || len(items) > policy.MaxTokenRoles {
			return verifiedToken{}, invalidClaims
		}
		for _, item := range items {
			role, ok := item.(string)
			if !ok || policy.CheckID(role, "roles") != nil {
				return verifiedToken{}, invalidClaims
			}
			roles = append(roles, role)
		}
		slices.Sort(roles)
		roles = slices.Compact(roles)
	}

	// RFC 7519 section 4.1.4: the token is valid before "exp" and from "nbf"
	// onwards, each widened by the configured leeway for clock difference.
	if !now.Before(expires.Add(v.skew)) {
		return verifiedToken{}, "expired"
	}
	if now.Add(v.skew).Before(notBefore) {
		return verifiedToken{}, "not_yet_valid"
	}
	return verifiedToken{subject: subject, roles: roles}, ""
}

// checkAudience accepts a string or a non-empty array of strings that names
// this gateway. RFC 7519 requires rejecting a token whose audience does not
// include the recipient.
func (v *Verifier) checkAudience(value any) string {
	switch audience := value.(type) {
	case string:
		if audience != v.audience {
			return wrongAudience
		}
		return ""
	case []any:
		named := false
		for _, item := range audience {
			name, ok := item.(string)
			if !ok {
				return invalidClaims
			}
			named = named || name == v.audience
		}
		if !named {
			return wrongAudience
		}
		return ""
	default:
		return invalidClaims
	}
}

// numericDate converts an RFC 7519 NumericDate, a JSON number of seconds since
// the epoch, possibly fractional, to a time. The claim arrives as a float64,
// which at current epoch values resolves about a quarter of a microsecond;
// every decision on it is second-scale. Any other JSON type, including null,
// is refused rather than converted.
func numericDate(value any) (time.Time, bool) {
	seconds, ok := value.(float64)
	if !ok || seconds < 0 || seconds > policy.MaxNumericDate {
		return time.Time{}, false
	}
	whole := math.Floor(seconds)
	nanos := math.Round((seconds - whole) * 1e9)
	return time.Unix(int64(whole), int64(nanos)), true
}
