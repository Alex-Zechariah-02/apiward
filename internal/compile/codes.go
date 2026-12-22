// The refusal codes the data plane answers and records: one typed constant
// per code, its text, and the ordered list the Dashboard reads.

package compile

// Code is one code the data plane answers or records. A string is not a
// Code, so a new code needs a constant here, and Codes then lists it for
// the Dashboard.
type Code uint8

// Refusal codes the data plane answers and records, shared by the request
// pipeline, the access checker and the monitor's replay of recorded requests.
const (
	// CodeNone is the code a forwarded request without a failure has.
	CodeNone Code = iota
	CodeBadRequest
	CodeUnavailable
	CodeNotFound
	CodeMethod
	CodeAddress
	CodeForbidden
	CodeUnauthenticated
	// CodeBlocked refuses an account on the blocked list.
	CodeBlocked
	CodePreflight
	CodeCORS
	// CodeNotCanonical refuses a rewritten path that is not canonical.
	CodeNotCanonical
	CodeAddressBlocked
	CodeRateLimited
	CodeTooLarge
	CodeMediaType
	CodeOverloaded
	CodeBusy
	CodeUnreachable
	CodeTimeout
	CodeIncomplete
	CodeInternal
	CodeHops
	// codeEnd stays last.
	codeEnd
)

// String is the code's text; CodeNone, codeEnd and any other value give "".
func (c Code) String() string {
	switch c {
	case CodeBadRequest:
		return "bad_request"
	case CodeUnavailable:
		return "gateway_unavailable"
	case CodeNotFound:
		return "not_found"
	case CodeMethod:
		return "method_not_allowed"
	case CodeAddress:
		return "address_not_allowed"
	case CodeForbidden:
		return "forbidden"
	case CodeUnauthenticated:
		return "unauthenticated"
	case CodeBlocked:
		return "account_blocked"
	case CodePreflight:
		return "cors_preflight"
	case CodeCORS:
		return "cors_refused"
	case CodeNotCanonical:
		return "path_not_canonical"
	case CodeAddressBlocked:
		return "address_blocked"
	case CodeRateLimited:
		return "rate_limited"
	case CodeTooLarge:
		return "payload_too_large"
	case CodeMediaType:
		return "unsupported_media_type"
	case CodeOverloaded:
		return "overloaded"
	case CodeBusy:
		return "upstream_busy"
	case CodeUnreachable:
		return "upstream_unavailable"
	case CodeTimeout:
		return "upstream_timeout"
	case CodeIncomplete:
		return "upstream_incomplete"
	case CodeInternal:
		return "internal_error"
	case CodeHops:
		return "max_forwards"
	case CodeNone, codeEnd:
		return ""
	default:
		return ""
	}
}

// Codes lists the text of each constant between CodeNone and codeEnd, in
// their order. A constant without a text gives "", which fails TestCodes.
func Codes() []string {
	codes := []string{}
	for code := CodeNone + 1; code < codeEnd; code++ {
		codes = append(codes, code.String())
	}
	return codes
}
