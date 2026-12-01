// The in-flight bound per upstream: one slow upstream may hold at most its
// share of the requests in flight, so it cannot starve the others (a
// bulkhead, as Envoy's per-cluster circuit breaker and HAProxy's per-server
// maxconn bound one backend).

package pipeline

import (
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

// upstreamSlots counts the requests in flight to each upstream; an upstream
// appears on its first request and stays, bounded by the policy's upstreams.
type upstreamSlots struct {
	max    int64
	counts sync.Map // upstream ID → *atomic.Int64
}

// take counts a request to upstream in, or returns nil when the upstream
// already has max in flight.
func (s *upstreamSlots) take(upstream string) *atomic.Int64 {
	value, ok := s.counts.Load(upstream)
	if !ok {
		value, _ = s.counts.LoadOrStore(upstream, new(atomic.Int64))
	}
	count, ok := value.(*atomic.Int64)
	if !ok {
		return nil
	}
	if !reserve(count, s.max) {
		return nil
	}
	return count
}

// reserve takes one place in count when fewer than max are held. It adds
// only below max, so a refused contender never shows a place it does not
// hold to the next one.
func reserve(count *atomic.Int64, max int64) bool {
	for {
		held := count.Load()
		if held >= max {
			return false
		}
		if count.CompareAndSwap(held, held+1) {
			return true
		}
	}
}

// takeUpstream reserves q's place at its upstream before admission, or
// refuses it 503 upstream_busy with Retry-After. The caller gives the place
// back when the exchange ends.
func (h *Handler) takeUpstream(q *request, upstream string) *atomic.Int64 {
	slot := h.upstreams.take(upstream)
	if slot == nil {
		RetrySoon(q.w)
		q.event.Reason = "upstream_busy"
		q.reject(audit.StageAudit, http.StatusServiceUnavailable, "upstream_busy")
	}
	return slot
}
