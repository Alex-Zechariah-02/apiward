// Per-API settings compiled once and shared by the API's rules: the upstream,
// the forward rule, browser access, response headers, the client address
// allow list and the rate rule that limits CORS preflights.

package compile

import (
	"net/netip"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// apiRule is one API's compiled settings.
type apiRule struct {
	upstream  string
	forward   *rewrite      // nil: the inbound path is forwarded unchanged
	cors      *CORS         // nil: no browser access
	response  *ResponseRule // nil: responses unchanged
	addresses ranges
	limited   bool      // addresses applies; false admits every client address
	preflight *RateRule // the rate rule of the API's preflights, if any (checkAPIs)
}

// compileAPIs checks the policy's APIs against the upstream inventory and
// compiles each API's own settings, keyed by API ID and in policy order.
func compileAPIs(p policy.Policy, endpoints map[string]*Endpoint) (map[string]*apiRule, []*apiRule, error) {
	apis := map[string]*apiRule{}
	ordered := make([]*apiRule, 0, len(p.APIs))
	for i, a := range p.APIs {
		if err := policy.CheckID(a.ID, "apis[%d].id", i); err != nil {
			return nil, nil, err
		}
		if _, exists := apis[a.ID]; exists {
			return nil, nil, policy.Invalid(policy.CodeDuplicateID, "apis[%d].id", i)
		}
		if _, ok := endpoints[a.Upstream]; !ok {
			return nil, nil, policy.Invalid(policy.CodeUnknownReference, "apis[%d].upstream", i)
		}
		api := &apiRule{upstream: a.Upstream, limited: a.AllowAddresses != nil}
		var err error
		if api.forward, err = compileForward(a.Forward, i); err != nil {
			return nil, nil, err
		}
		if api.cors, err = compileCORS(a.CORS, i); err != nil {
			return nil, nil, err
		}
		if api.response, err = compileResponse(a.ResponseHeaders, i); err != nil {
			return nil, nil, err
		}
		prefixes, err := compileAddresses(a.AllowAddresses, i)
		if err != nil {
			return nil, nil, err
		}
		api.addresses = newRanges(prefixes)
		apis[a.ID] = api
		ordered = append(ordered, api)
	}
	return apis, ordered, nil
}

// compileAddresses checks an allow list: 1 to 256 distinct ranges in
// canonical CIDR form; IPv4 ranges are written as IPv4, never IPv4-mapped,
// because client addresses are compared unmapped.
func compileAddresses(ranges []string, i int) ([]netip.Prefix, error) {
	if ranges == nil {
		return nil, nil
	}
	if len(ranges) < 1 || len(ranges) > policy.MaxAllowAddresses {
		return nil, policy.Invalid(policy.CodeInvalidValue, "apis[%d].allow_addresses", i)
	}
	out := make([]netip.Prefix, 0, len(ranges))
	seen := map[netip.Prefix]bool{}
	for j, text := range ranges {
		prefix, ok := policy.ParseRange(text)
		if !ok || prefix.String() != text || seen[prefix] {
			return nil, policy.Invalid(policy.CodeInvalidValue, "apis[%d].allow_addresses[%d]", i, j)
		}
		seen[prefix] = true
		out = append(out, prefix)
	}
	return out, nil
}

// checkAPIs applies the rules that depend on an API's operations: every CORS
// method is a method of one of them, and origins ["*"] is allowed only
// without credentials on an API whose operations are all public. It also
// picks each API's preflight rate rule: the strictest of its public
// operations' rules, so no public operation's quota is looser for a
// preflight than for the request it announces; on an API without public
// operations, the strictest of all its operations' rules, so a client
// without a token cannot send it preflights without limit. apis and rules
// hold the compiled APIs and operations in policy order.
func checkAPIs(p policy.Policy, apis []*apiRule, rules []*Rule) error {
	for i, a := range p.APIs {
		api := apis[i]
		methods, public, open := map[string]bool{}, true, false
		var strictest *RateRule
		for k, op := range p.Operations {
			if op.API != a.ID {
				continue
			}
			methods[op.Method] = true
			public = public && op.Auth == policy.AuthNone
			open = open || op.Auth == policy.AuthNone
			rate := rules[k].rate
			if rate != nil && (strictest == nil || rate.stricter(strictest)) {
				strictest = rate
			}
			if op.Auth == policy.AuthNone && rate != nil && (api.preflight == nil || rate.stricter(api.preflight)) {
				api.preflight = rate
			}
		}
		if !open {
			api.preflight = strictest
		}
		if api.cors == nil {
			continue
		}
		for j, method := range a.CORS.Methods {
			if !methods[method] {
				return policy.Invalid(policy.CodeInvalidValue, "apis[%d].cors.methods[%d]", i, j)
			}
		}
		if api.cors.any && (api.cors.credentials || !public) {
			return policy.Invalid("CORS_WILDCARD_NOT_ALLOWED", "apis[%d].cors.origins", i)
		}
	}
	return nil
}
