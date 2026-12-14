// Host and header conditions: their compiler checks, how a request is matched
// against them, and the checks that keep a target's conditioned operations
// unambiguous (helpers in variants.go).

package compile

import (
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// maxHeaderValue keeps a condition value within the length an access question may use.
const maxHeaderValue = 256

// condition is a compiled When: lower-case host patterns and header
// conditions with canonical names.
type condition struct {
	hosts   []string
	headers []policy.HeaderCondition
}

// Inbound is what a request offers to conditions: its Host value as received
// (any case, any port) and its header fields.
type Inbound struct {
	Host   string
	Header http.Header
}

// compileWhen checks an operation's conditions: at least one, 1-16 lower-case
// DNS host patterns, 1-8 header conditions on distinct names a header schema
// could declare (checkHeaderSchema's rule), each with a visible value.
func compileWhen(w *policy.When, i int) (*condition, error) {
	if len(w.Hosts) == 0 && len(w.Headers) == 0 {
		return nil, policy.Invalid(policy.CodeInvalidValue, "operations[%d].when", i)
	}
	// Every request walks every host pattern and header condition, so both stay short.
	if len(w.Hosts) > policy.MaxWhenHosts || len(w.Headers) > policy.MaxWhenHeaders {
		return nil, policy.Invalid(policy.CodeLimitExceeded, "operations[%d].when", i)
	}
	c := &condition{}
	for j, host := range w.Hosts {
		if !hostPattern(host) || slices.Contains(c.hosts, host) {
			return nil, policy.Invalid(policy.CodeInvalidValue, "operations[%d].when.hosts[%d]", i, j)
		}
		c.hosts = append(c.hosts, host)
	}
	for j, h := range w.Headers {
		name := http.CanonicalHeaderKey(h.Name)
		if !policyHeader(name) || slices.ContainsFunc(c.headers, func(o policy.HeaderCondition) bool { return o.Name == name }) {
			return nil, policy.Invalid(policy.CodeInvalidValue, "operations[%d].when.headers[%d].name", i, j)
		}
		if !headerValue(h.Value) {
			return nil, policy.Invalid(policy.CodeInvalidValue, "operations[%d].when.headers[%d].value", i, j)
		}
		c.headers = append(c.headers, policy.HeaderCondition{Name: name, Value: h.Value})
	}
	return c, nil
}

// hostPattern accepts a lower-case DNS name, optionally after "*.".
func hostPattern(host string) bool {
	name := strings.TrimPrefix(host, "*.")
	if name == "" || len(name) > maxDNS {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !isLabel(label) {
			return false
		}
	}
	return true
}

// headerValue accepts visible ASCII with inner spaces: a received value has
// its surrounding spaces removed, so such a value could never match.
func headerValue(value string) bool {
	if value == "" || len(value) > maxHeaderValue || value[0] == ' ' || value[len(value)-1] == ' ' {
		return false
	}
	for _, c := range []byte(value) {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// count ranks conditions: the host list counts once, each header once.
func (c *condition) count() int {
	n := len(c.headers)
	if len(c.hosts) > 0 {
		n++
	}
	return n
}

// holds reports whether a request meets every condition. host is already
// lower-case without a port. A header sent more than once never holds, so
// the gateway and an upstream cannot read different values.
func (c *condition) holds(host string, header http.Header) bool {
	if len(c.hosts) > 0 && !slices.ContainsFunc(c.hosts, func(p string) bool { return hostMatches(p, host) }) {
		return false
	}
	for _, h := range c.headers {
		values := header.Values(h.Name)
		if len(values) != 1 || values[0] != h.Value {
			return false
		}
	}
	return true
}

// hostMatches compares a pattern with a host name; "*.d" matches any name
// ending in ".d" (one label or more), never d itself.
func hostMatches(pattern, host string) bool {
	domain, wildcard := strings.CutPrefix(pattern, "*.")
	if !wildcard {
		return pattern == host
	}
	return len(host) > len(domain)+1 && strings.HasSuffix(host, "."+domain)
}

// requestHost lower-cases the Host value and removes its port.
func requestHost(host string) string {
	// Without a colon there is no port, and SplitHostPort would only fail.
	if strings.IndexByte(host, ':') >= 0 {
		if name, _, err := net.SplitHostPort(host); err == nil {
			host = name
		}
	}
	return strings.ToLower(host)
}

// overlaps reports whether one request could meet both conditions.
func (c *condition) overlaps(o *condition) bool {
	if len(c.hosts) > 0 && len(o.hosts) > 0 && !slices.ContainsFunc(c.hosts, func(a string) bool {
		return slices.ContainsFunc(o.hosts, func(b string) bool { return hostMatches(a, b) || hostMatches(b, a) || a == b })
	}) {
		return false
	}
	for _, h := range c.headers {
		for _, g := range o.headers {
			if h.Name == g.Name && h.Value != g.Value {
				return false
			}
		}
	}
	return true
}

// checkVariants refuses, per target and method, two conditioned operations
// of equal rank that one request could meet (TARGET_COLLISION), and a
// conditioned operation weaker than the unconditioned one (CONDITION_WEAKER).
// It sorts each variant list most conditions first and points each variant
// with an unconditioned sibling at that sibling's rate counter.
func checkVariants(targets map[string]*target, ops []policy.Operation) error {
	sorted := slices.SortedFunc(maps.Values(targets), func(a, b *target) int { return strings.Compare(a.pattern, b.pattern) })
	for _, t := range sorted {
		for _, method := range slices.Sorted(maps.Keys(t.variants)) {
			variants := t.variants[method]
			slices.SortStableFunc(variants, func(a, b *Rule) int { return b.when.count() - a.when.count() })
			if err := checkCollisions(variants); err != nil {
				return err
			}
			base := t.methods[method]
			if base == nil {
				continue
			}
			for _, v := range variants {
				if weaker(v, base, ops[v.index], ops[base.index]) {
					return policy.Invalid("CONDITION_WEAKER", "operations[%d].when", v.index)
				}
				// Alternating conditions must not multiply the plain
				// operation's quota: the variant counts on its counter.
				v.counter = base.operation
			}
			shareWindows(base, variants)
		}
	}
	return nil
}

// checkCollisions refuses the first variant, in the given order, that one
// request could select together with an earlier variant of equal rank. Two
// conditions on the same header names overlap only when every value is equal,
// so variants are grouped by their names and values: within one name set only
// equal values are compared, which keeps the common case (one header, many
// values) linear; variants with other name sets are compared pairwise.
func checkCollisions(variants []*Rule) error {
	byValues, byNames := map[string][]*Rule{}, map[string][]*Rule{}
	rank := -1
	for _, v := range variants {
		if v.when.count() != rank {
			rank, byValues, byNames = v.when.count(), map[string][]*Rule{}, map[string][]*Rule{}
		}
		names, values := v.when.keys()
		collides := slices.ContainsFunc(byValues[values], func(o *Rule) bool { return o.when.overlaps(v.when) })
		for other, group := range byNames {
			if other != names && slices.ContainsFunc(group, func(o *Rule) bool { return o.when.overlaps(v.when) }) {
				collides = true
			}
		}
		if collides {
			return policy.Invalid("TARGET_COLLISION", "operations[%d].when", v.index)
		}
		byValues[values] = append(byValues[values], v)
		byNames[names] = append(byNames[names], v)
	}
	return nil
}
