// Rate stage of the request pipeline and the limiter's monotonic clock.

package pipeline

import (
	"net/http"
	"strconv"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/fault"
)

// Clock reads limiter time: a wall-clock anchor taken once plus the
// monotonic time elapsed since, so wall-clock steps do not move it.
type Clock struct{ anchor time.Time }

// NewClock anchors limiter time at the wall clock now.
func NewClock() Clock { return Clock{anchor: time.Now()} }

func (c Clock) now() int64 {
	if ms, ok := fault.RateClockFault(); ok {
		return ms
	}
	return c.anchor.UnixMilli() + time.Since(c.anchor).Milliseconds()
}

// limit runs the rate stage. The counter is the rule's (a conditioned
// operation shares its unconditioned sibling's), keyed by the verified
// subject or the client address: the socket peer, or the address a peer in
// data.trusted_proxies forwards; an untrusted peer's forwarding headers never
// choose an address counter. It answers a refusal itself and reports whether
// the request may continue.
func (h *Handler) limit(q *request, rule *compile.Rule) bool {
	if rule.Rate() == nil {
		q.event.Stages[audit.StageRate] = audit.StageNotApplicable
		return true
	}
	key := counterKey{operation: rule.Counter(), keyType: rule.RateKey(), key: q.event.Subject}
	if rule.RateKey() == compile.RateKeyAddress {
		key.key = q.rateAddress
	}
	if !h.admitRate(q, audit.StageRate, key, rule.Rate(), rule.RateWindows()) {
		return false
	}
	q.pass(audit.StageRate)
	return true
}

// admitRate counts one request on key and answers a refusal at stage when
// the limit is reached, the table is full or an address key is missing
// (every key type but the subject counts by client address).
func (h *Handler) admitRate(q *request, stage int, key counterKey, rule *compile.RateRule, windows []int64) bool {
	if key.keyType != compile.RateKeySubject && key.key == "" {
		q.event.Reason = reasonPeer
		q.reject(stage, http.StatusBadRequest, compile.CodeBadRequest)
		return false
	}
	decision, wait := h.limiter.admit(key, rule, windows, h.clock.now())
	switch decision {
	case rateAdmitted:
		return true
	case rateExceeded:
		q.w.Header().Set("Retry-After", strconv.FormatInt(wait, 10))
		q.event.Reason = "quota_exceeded"
		q.reject(stage, http.StatusTooManyRequests, compile.CodeRateLimited)
		return false
	case rateNoCapacity:
		q.event.Reason = "rate_capacity"
		q.reject(stage, http.StatusServiceUnavailable, compile.CodeUnavailable)
		return false
	default:
		q.fail(stage, "limiter: unknown decision")
		return false
	}
}
