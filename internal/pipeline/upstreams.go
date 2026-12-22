// The in-flight bound per upstream: one slow upstream may hold at most its
// share of the requests in flight, so it cannot starve the others (a
// bulkhead, as Envoy's per-cluster circuit breaker and HAProxy's per-server
// maxconn bound one backend).

package pipeline

import (
	"net/http"
	"sync"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
)

// upstreamSlots counts the requests in flight to each upstream. An upstream
// has an entry only while it has requests in flight, so upstreams renamed by
// later policies leave nothing behind.
type upstreamSlots struct {
	max    int64
	mu     sync.Mutex
	counts map[string]int64 // upstream ID → requests in flight; guarded by mu
}

// take counts a request to upstream in, or reports false when the upstream
// already has max in flight.
func (s *upstreamSlots) take(upstream string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.counts[upstream] >= s.max {
		return false
	}
	if s.counts == nil {
		s.counts = map[string]int64{}
	}
	s.counts[upstream]++
	return true
}

// release gives back a place take gave, removing the upstream's entry when
// it was the last.
func (s *upstreamSlots) release(upstream string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.counts[upstream] <= 1 {
		delete(s.counts, upstream)
		return
	}
	s.counts[upstream]--
}

// takeUpstream reserves q's place at its upstream before admission, or
// refuses it 503 upstream_busy with Retry-After. The caller releases the
// place when the exchange ends.
func (h *Handler) takeUpstream(q *request, upstream string) bool {
	if h.upstreams.take(upstream) {
		return true
	}
	RetrySoon(q.w)
	q.event.Reason = compile.CodeBusy.String()
	q.reject(audit.StageAudit, http.StatusServiceUnavailable, compile.CodeBusy)
	return false
}
