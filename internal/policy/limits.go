// Limits and identifier formats shared by policy decoding, compilation and the store.

package policy

import "fmt"

// Each bound keeps the work and memory of one decode or one validation
// small and predictable; none is a setting, since no compared gateway
// exposes its JSON parser bounds and no register row shows one bites.
const (
	// MaxJSONDepth: deeper nesting than any API body or schema needs, and
	// the decoder's stack stays small.
	MaxJSONDepth = 16
	// MaxJSONValues: values per schema, and the least a body may hold
	// (BodyValues); bounds decoding and validation work per request.
	MaxJSONValues = 4096
	// MaxSchemaDepth: nesting of one schema or headers value inside a
	// policy, counted from that value; the rest of the document keeps
	// MaxPolicyDepth.
	MaxSchemaDepth = 32
	// bytesPerValue is the smallest share of a body one value takes in a
	// body of small values ("1," is two bytes; eight leaves room for keys).
	bytesPerValue = 8
	// MaxNumberLength and maxExponentDigits: number literals the validator
	// compares exactly without arbitrary-precision cost.
	MaxNumberLength   = 32
	maxExponentDigits = 3
	// MaxSchemaProperties and MaxEnumValues: members a schema object may
	// list, which bounds each object's validation.
	MaxSchemaProperties = 64
	MaxEnumValues       = 64
	// MaxSchemaLength: the largest string length keyword; a longer string
	// could not fit in the largest body (MaxBodyLimit).
	MaxSchemaLength = MaxBodyLimit
	// MaxHeaderName: header names an operation may name; real names are
	// far shorter.
	MaxHeaderName = 64
)

// BodyValues is the value budget of a body whose ceiling is maxBytes: the
// larger of MaxJSONValues and one value per bytesPerValue bytes, so a body
// at its ceiling is refused for its size, not for a count of small values.
func BodyValues(maxBytes int64) int {
	return max(MaxJSONValues, int(maxBytes/bytesPerValue))
}

// IsSubjectID accepts 1 to 128 printable ASCII characters without spaces. The
// same rule applies to the "sub" claim, so a subject identifier is always
// safe to log and to forward in a header.
func IsSubjectID(id string) bool {
	if id == "" || len(id) > MaxSubjectLength {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x21 || id[i] > 0x7e {
			return false
		}
	}
	return true
}

// CheckID accepts short identifiers made of letters, digits, '.', '_' and
// '-', starting with a letter or digit, so identifiers are safe to log and to
// compare byte for byte.
func CheckID(id, field string, args ...any) error {
	if id == "" || len(id) > MaxIDLength {
		return Invalid(CodeInvalidValue, field, args...)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		alphanumeric := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if alphanumeric {
			continue
		}
		if i == 0 || (c != '.' && c != '_' && c != '-') {
			return Invalid(CodeInvalidValue, field, args...)
		}
	}
	return nil
}

// Unrouted is the label of traffic that matched no route and of a series
// past the series cap; a new draft change may not use it as an API ID or
// an endpoint ID.
const Unrouted = "unknown"

// CheckReserved refuses the reserved label Unrouted as an API ID or an
// endpoint ID, naming the first member that uses it. Only a new draft
// change runs it, so a stored policy that uses the ID keeps loading.
func (p Policy) CheckReserved() error {
	for i, api := range p.APIs {
		if api.ID == Unrouted {
			return Invalid(CodeInvalidValue, "apis[%d].id", i)
		}
	}
	for i, operation := range p.Operations {
		if operation.ID == Unrouted {
			return Invalid(CodeInvalidValue, "operations[%d].id", i)
		}
	}
	return nil
}

// IDPattern is the regular expression form of CheckID: it accepts exactly
// the identifiers CheckID accepts, and Go's regexp and JavaScript's RegExp
// read it the same way.
func IDPattern() string {
	return fmt.Sprintf("^[A-Za-z0-9][A-Za-z0-9._-]{0,%d}$", MaxIDLength-1)
}

// SubjectPattern is the regular expression form of IsSubjectID: it accepts
// exactly the subject identifiers IsSubjectID accepts, and Go's regexp and
// JavaScript's RegExp read it the same way.
func SubjectPattern() string {
	return fmt.Sprintf("^[!-~]{1,%d}$", MaxSubjectLength)
}

// ClipBytes is the most bytes of untrusted text Clip keeps.
const ClipBytes = 256

// Clip shortens untrusted text to ClipBytes bytes, without splitting a UTF-8
// sequence, before it is echoed in a report or an error.
func Clip(text string) string {
	if len(text) <= ClipBytes {
		return text
	}
	cut := ClipBytes
	for cut > 0 && text[cut]&0xc0 == 0x80 {
		cut--
	}
	return text[:cut] + "…"
}
