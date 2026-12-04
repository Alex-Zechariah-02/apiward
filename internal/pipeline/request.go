// Per-request stage state.

package pipeline

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"runtime/debug"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
)

// Codes and reasons the pipeline writes in more than one place.
const (
	codeInternal         = "internal_error"
	codeTooLarge         = "payload_too_large"
	unsupportedMediaType = "unsupported_media_type"
	upstreamBusy         = "upstream_busy"
	reasonPeer           = "invalid_peer_address"
	reasonTooLarge       = "too_large"
	reasonRead           = "read_failed"
)

// request tracks one request through the stages for its security event.
type request struct {
	// keys is the trust material captured with the generation.
	keys         KeySnapshot
	event        audit.Event
	w            http.ResponseWriter
	audit        *audit.AuditLog
	observations *monitor.Observations
	started      time.Time
	// addr is the client address, parsed once; the zero value when the
	// peer's address did not parse. rateAddress keys the client's
	// address-based rate counters: the address, or for IPv6 its prefix.
	addr         netip.Addr
	rateAddress  string
	forwardedFor string
	// outcome is whether the request's outcome record is written.
	outcome outcome
	// unread is a declared HTTP/1 request body validation has not consumed,
	// nil once it has. HTTP/2 needs no connection close for it: the server
	// resets the stream, and "Connection: close" would end every stream on
	// the connection (a GOAWAY).
	unread io.Reader
}

// outcome is how far a request's outcome record has got: open until it is
// written, recorded after. A panic while open is recorded and answered 500;
// one after may have a response under way, so its connection is aborted.
type outcome uint8

const (
	outcomeOpen outcome = iota
	outcomeRecorded
)

func (q *request) pass(stage int) { q.event.Stages[stage] = audit.StagePass }

func (q *request) reject(stage int, status int, code string) {
	q.refuse(stage, audit.StageReject, status, code, code)
}

// fail ends the request at stage with 503 gateway_unavailable because a
// module failed; reason names the module and says why, without request data,
// and is what the record keeps as its error.
func (q *request) fail(stage int, reason string) {
	q.refuse(stage, audit.StageFail, http.StatusServiceUnavailable, compile.CodeUnavailable, reason)
}

// refuse records the stage result and the refusal, then answers with code.
func (q *request) refuse(stage int, result string, status int, code, recorded string) {
	q.settle(stage, result, status, recorded)
	if budgetedRefusal(stage, status) {
		q.event.Time = q.audit.RecordRefusal(q.event)
	} else {
		q.event.Time = q.audit.Record(q.event)
	}
	q.outcome = outcomeRecorded
	q.answer(status, code)
}

func budgetedRefusal(stage, status int) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
		return true
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return stage == audit.StageRoute
	case http.StatusBadRequest:
		// At ROUTE only an invalid Max-Forwards field is refused 400.
		return stage == audit.StageCanonical || stage == audit.StageRoute
	default:
		return false
	}
}

// summarise refuses at INGRESS a request no policy can act on. The security
// log counts it under reason in its next ingress summary instead of keeping
// a record of its own, so a flood of such requests costs no record each.
func (q *request) summarise(reason string, status int, code string) {
	q.event.Reason = reason
	q.settle(audit.StageIngress, audit.StageReject, status, code)
	q.audit.Summarise(reason, q.event.ClientAddress)
	q.event.Time = time.Now().UTC()
	q.outcome = outcomeRecorded
	q.answer(status, code)
}

// settle completes the event of a refused request.
func (q *request) settle(stage int, result string, status int, recorded string) {
	q.event.Kind, q.event.Stage, q.event.Decision = audit.RequestRejected, audit.StageName(stage), "reject"
	q.event.Stages[stage] = result
	q.event.Status, q.event.Error = status, recorded
	q.event.DurationMS = float64(time.Since(q.started)) / float64(time.Millisecond)
}

// lingerTime bounds how long a refusal discards an unread body before the
// connection closes: net/http's own wait before closing on a body over its
// limit (rstAvoidanceDelay, 500 ms); Envoy waits 1 s (delayed_close_timeout)
// and nginx reads on while lingering_close lasts.
const lingerTime = 500 * time.Millisecond

// answer reports a refused request to monitoring and writes its error.
func (q *request) answer(status int, code string) {
	q.observations.Record(q.event)
	if q.unread == nil {
		writeError(q.w, status, code, q.event.RequestID)
		return
	}
	// Closing the connection stops net/http from reading the unread body
	// before it writes the rejection, which a client that declares a body
	// and never sends it could otherwise hold open.
	q.w.Header().Set("Connection", "close")
	control := http.NewResponseController(q.w)
	duplex := control.EnableFullDuplex()
	writeError(q.w, status, code, q.event.RequestID)
	if duplex == nil {
		q.linger(control)
	}
	// After the handler net/http still reads up to 256 KiB of an unread
	// chunked body, from a client that may have stalled; an expired read
	// deadline ends that read at once, so the connection closes. A writer
	// without deadlines (ErrNotSupported) leaves read_timeout to bound it.
	_ = control.SetReadDeadline(time.Now())
}

// linger sends the written refusal and then discards the unread body until
// it ends or lingerTime passes. A close with the client's bytes still unread
// resets the connection, and the reset discards the refusal the client has
// not read yet.
func (q *request) linger(control *http.ResponseController) {
	if control.Flush() != nil || control.SetReadDeadline(time.Now().Add(lingerTime)) != nil {
		return
	}
	// The discard ends at the body's end, the deadline or a failed read; the
	// connection closes after it in every case, so the error changes nothing.
	_, _ = io.Copy(io.Discard, q.unread)
}

// forwarded records the outcome of a request that was handed to the
// forwarder. The durable record leaves the stage results out: the admission
// record of the same request holds them, and the decision tells FORWARD's.
func (q *request) forwarded(status int, decision, code string) {
	q.event.Kind, q.event.Stage = audit.RequestForwarded, audit.StageName(audit.StageForward)
	q.event.Decision, q.event.Status, q.event.Error = decision, status, code
	q.event.DurationMS = float64(time.Since(q.started)) / float64(time.Millisecond)
	outcome := q.event
	clear(outcome.Stages[:])
	q.event.Time = q.audit.Record(outcome)
	q.outcome = outcomeRecorded
	q.observations.Record(q.event)
}

// answerPreflight records and answers a CORS preflight: 204, with whatever
// CORS headers the caller set. It is never forwarded.
func (q *request) answerPreflight(allowed bool) {
	if !allowed {
		q.answered("refused", compile.CodeCORS, audit.StageReject)
		return
	}
	q.answered(audit.DecisionAllowed, compile.CodePreflight, audit.StagePass)
}

// answered records and answers 204 an OPTIONS request the gateway answers
// itself at ROUTE, with whatever headers the caller set: a CORS preflight or
// one whose Max-Forwards is 0. It is never forwarded. A refused preflight
// takes its record from the client address's refusal budget.
func (q *request) answered(decision, code, result string) {
	q.event.Kind, q.event.Stage, q.event.Status = "request.preflight", audit.StageName(audit.StageRoute), http.StatusNoContent
	q.event.Decision, q.event.Error, q.event.Stages[audit.StageRoute] = decision, code, result
	q.event.DurationMS = float64(time.Since(q.started)) / float64(time.Millisecond)
	if result == audit.StageReject {
		q.event.Time = q.audit.RecordRefusal(q.event)
	} else {
		q.event.Time = q.audit.Record(q.event)
	}
	q.outcome = outcomeRecorded
	q.observations.Record(q.event)
	q.w.WriteHeader(http.StatusNoContent)
}

// recoverPanic ends a request whose enforcement panicked, which net/http
// would otherwise end with no outcome in the security log. A request with no
// outcome yet is recorded as failed (internal_error) and answered 500;
// nothing was sent for it, since every response is written with or after its
// outcome. A request whose outcome is recorded may have a response under way,
// so its connection is aborted. The forwarder's own abort, http.ErrAbortHandler,
// passes through: its outcome is recorded by the forward stage.
func (q *request) recoverPanic() {
	recovered := recover()
	if recovered == nil {
		return
	}
	if recovered == http.ErrAbortHandler {
		panic(recovered)
	}
	slog.Error("panic in request", "request_id", q.event.RequestID, "panic", fmt.Sprint(recovered), "stack", string(debug.Stack()))
	if q.outcome == outcomeRecorded {
		panic(http.ErrAbortHandler)
	}
	q.event.Kind, q.event.Decision = audit.RequestRejected, audit.DecisionFailed
	q.event.Status, q.event.Error, q.event.Reason = http.StatusInternalServerError, codeInternal, codeInternal
	q.event.DurationMS = float64(time.Since(q.started)) / float64(time.Millisecond)
	q.event.Time = q.audit.Record(q.event)
	q.observations.Record(q.event)
	writeError(q.w, http.StatusInternalServerError, codeInternal, q.event.RequestID)
}
