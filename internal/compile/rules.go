// Rate and header rules compiled into a generation.

package compile

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

const (
	RateAlgorithm  = "sliding-window"
	RateKeySubject = "subject"
	RateKeyAddress = "client_address"
	// MaxRateCount is far above any per-account rate a small team's API
	// serves, so it refuses only a mistyped count, not a real limit.
	MaxRateCount = 1_000_000
	// MaxWindowSec is one day: a longer window is a quota, which the
	// sliding-window limiter does not keep across restarts.
	MaxWindowSec = 86_400
	// SweepInterval is how many admissions pass between removals of expired
	// counters: often enough to bound memory, rarely enough to cost little.
	SweepInterval = 1024
	// RequestIDHeader is the gateway-owned request ID header.
	RequestIDHeader = "X-Request-Id"
	// ForwardedForHeader is the forwarding-chain header.
	ForwardedForHeader = "X-Forwarded-For"
)

// RateKeys lists what a rate rule may count requests by.
func RateKeys() []string {
	return []string{RateKeySubject, RateKeyAddress}
}

// RateCountValid reports whether count is inside the accepted rate count range.
func RateCountValid(count int64) bool {
	return count >= 1 && count <= MaxRateCount
}

// RateRule is a compiled rate rule: at most count requests per window
// milliseconds for each verified subject or each direct client address.
type RateRule struct {
	count  int64
	window int64 // milliseconds
}

// stricter reports whether r allows fewer requests per unit of time than
// other; at an equal rate the longer window is stricter.
func (r *RateRule) stricter(other *RateRule) bool {
	mine, theirs := r.count*other.window, other.count*r.window
	return mine < theirs || mine == theirs && r.window > other.window
}

func CompileRate(rule policy.RateRule, field string) (*RateRule, error) {
	if rule.Algorithm != RateAlgorithm {
		return nil, policy.Invalid(policy.CodeUnsupported, "%s.algorithm", field)
	}
	if !slices.Contains(RateKeys(), rule.Key) {
		return nil, policy.Invalid(policy.CodeUnsupported, "%s.key", field)
	}
	if !RateCountValid(rule.Count) {
		return nil, policy.Invalid(policy.CodeInvalidValue, "%s.count", field)
	}
	if rule.WindowSeconds < 1 || rule.WindowSeconds > MaxWindowSec {
		return nil, policy.Invalid(policy.CodeInvalidValue, "%s.window_seconds", field)
	}
	return &RateRule{count: rule.Count, window: rule.WindowSeconds * time.Second.Milliseconds()}, nil
}

// IsGatewayHeader reports whether only the gateway may set the named header.
func IsGatewayHeader(name string) bool {
	name = http.CanonicalHeaderKey(name)
	return name == RequestIDHeader || strings.HasPrefix(name, policy.GatewayPrefix)
}
