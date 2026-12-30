// Admission and forwarding: the durable admission record, the headers the
// upstream may rely on, and the hand-over to the forwarder with the record
// of its outcome.

package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/forward"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// send reserves the upstream slot, signs the identity assertion, records the
// admission of a request that passed every stage, then forwards it to
// destination and records the outcome.
func (h *Handler) send(q *request, r *http.Request, g *compile.Generation, rule *compile.Rule, roles []string, destination compile.Destination) {
	w := q.w
	if !h.takeUpstream(q, rule.Upstream()) {
		return
	}
	defer h.upstreams.release(rule.Upstream())
	assertion, ok := h.assert(q, rule, roles, r.Method, destination.Path())
	if !ok {
		return
	}
	// Admission requires a durable audit record before anything is forwarded.
	// The record is written only when AUDIT passes, so it says so; q.event
	// keeps its outcome empty until forwarding or refusal settles it.
	admitted := q.event
	admitted.Kind, admitted.Stage, admitted.Decision = audit.RequestAdmitted, audit.StageName(audit.StageAudit), "admit"
	admitted.Stages[audit.StageAudit] = audit.StagePass
	ctx, cancel := context.WithTimeout(r.Context(), h.auditTimeout)
	err := q.audit.Commit(ctx, admitted)
	ended := ctx.Err()
	cancel()
	q.admitted = err == nil || errors.Is(err, audit.ErrTaken)
	if err != nil {
		// An admission whose wait ended was withdrawn, or is written and
		// superseded by this refusal of the same request.
		switch {
		case !errors.Is(err, audit.ErrTimedOut):
		case errors.Is(ended, context.Canceled):
			q.event.Reason = reasonGone
		default:
			q.event.Reason = "audit_timeout"
			RetrySoon(w)
		}
		q.reject(audit.StageAudit, http.StatusServiceUnavailable, compile.CodeUnavailable)
		return
	}
	q.pass(audit.StageAudit)

	r.Header.Set(compile.RequestIDHeader, q.event.RequestID)
	r.Header.Set(policy.GenerationHeader, g.ID())
	if !rule.Public() {
		// The upstream can rely on these for its own object-level rules: client
		// copies were removed at ingress.
		r.Header.Set(policy.SubjectHeader, q.event.Subject)
		r.Header.Set(policy.RolesHeader, strings.Join(roles, ","))
	}
	if assertion != "" {
		r.Header.Set(policy.AssertionHeader, assertion)
	}
	// Nothing was sent yet for a client that left meanwhile, and the record says so.
	if errors.Is(r.Context().Err(), context.Canceled) {
		q.event.Reason = reasonGone
		q.reject(audit.StageBind, http.StatusServiceUnavailable, compile.CodeUnavailable)
		return
	}
	bound := forward.Bind(r.Context(), destination, q.keys.Network, q.forwardedFor)
	r = r.WithContext(bound)
	q.pass(audit.StageBind)

	recorder := &statusRecorder{ResponseWriter: w, response: rule.Response(), requestID: q.event.RequestID}
	finished := false
	defer func(ctx context.Context) {
		if !finished {
			q.event.UpstreamMS = upstreamMS(ctx)
			q.abandoned(recover(), recorder)
		}
	}(bound)
	forwardErr := h.forward(recorder, r)
	finished = true
	if recorder.wrote {
		recorder.own()
	}
	q.event.UpstreamMS = upstreamMS(bound)
	if forwardErr != nil {
		status, code := forward.ForwardFailure(forwardErr)
		q.event.Reason = forward.FailureReason(forwardErr)
		if d, ok := forward.Bound(bound); ok && d.Endpoint() != nil {
			q.event.UpstreamAddress = d.Endpoint().Address()
		}
		// The outcome comes first: an answer to a client that is gone aborts
		// the handler (writeError), which would leave the outcome unrecorded.
		q.forwarded(status, audit.DecisionUpstream, code)
		if !recorder.wrote {
			writeError(w, status, code.String(), q.event.RequestID)
		}
		return
	}
	q.forwarded(recorder.status, audit.DecisionForwarded, compile.CodeNone)
}

// abandoned records a forward that ended in a panic, recovered as recovered.
// The forwarder aborts a response it cannot complete, such as a truncated
// upstream body, by panicking with http.ErrAbortHandler after the status was
// sent: that is an upstream failure, and the abort goes on, so the server
// closes the connection and the client sees the response is incomplete. Any
// other panic is the gateway's own failure: answered 500 internal_error when
// nothing was sent, and otherwise aborted the same way.
func (q *request) abandoned(recovered any, recorder *statusRecorder) {
	if recovered == nil || recovered == http.ErrAbortHandler {
		q.forwarded(recorder.status, audit.DecisionUpstream, compile.CodeIncomplete)
		if recovered != nil {
			panic(recovered)
		}
		return
	}
	slog.Error("panic in forwarder", "request_id", q.event.RequestID, "panic", fmt.Sprint(recovered), "stack", string(debug.Stack()))
	if recorder.wrote {
		q.forwarded(recorder.status, audit.DecisionFailed, compile.CodeInternal)
		panic(http.ErrAbortHandler)
	}
	q.forwarded(http.StatusInternalServerError, audit.DecisionFailed, compile.CodeInternal)
	writeError(recorder.ResponseWriter, http.StatusInternalServerError, compile.CodeInternal.String(), q.event.RequestID)
}

// upstreamMS is the upstream time the exchange bound to ctx measured, in
// milliseconds, for every terminal event of a forward.
func upstreamMS(ctx context.Context) float64 {
	return float64(forward.UpstreamTime(ctx)) / float64(time.Millisecond)
}
