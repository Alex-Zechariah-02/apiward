// The data-plane request pipeline: every stage from ingress to forwarding.

package pipeline

import (
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/module"
)

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := &request{
		w:            w,
		audit:        h.audit,
		observations: h.observations,
		started:      time.Now(),
		event:        audit.Event{RequestID: audit.NewRequestID(), Time: time.Now().UTC(), Method: r.Method, Path: r.URL.Path},
	}
	if r.ProtoMajor == 1 && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
		q.unread = r.Body
	}
	defer q.recoverPanic()
	w.Header().Set(compile.RequestIDHeader, q.event.RequestID)
	if len(h.extensions) > 0 {
		q.event.Modules = make(map[string]string, len(h.extensions))
		for _, info := range h.extensions {
			q.event.Modules[info.ID] = audit.StageNotRun
		}
	}
	if peer, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		q.addr, q.forwardedFor = h.clientAddress(peer.Addr().Unmap(), r.Header)
		q.event.ClientAddress = q.addr.String()
		q.rateAddress = h.rateAddress(q.addr, q.event.ClientAddress)
	}
	// Keep credentials only for authentication; discard client identity metadata
	// before any ingress refusal as well as before forwarding.
	credentials := r.Header.Values("Authorization")
	q.event.SetIdentityKnown(len(credentials) == 0)
	StripUntrusted(r.Header)
	// RFC 9110 section 7.8: a server ignores Upgrade in an HTTP/1.0 request.
	if !r.ProtoAtLeast(1, 1) {
		r.Header.Del("Upgrade")
	}

	body, ok := h.receive(q, r)
	if !ok {
		return
	}
	// Overload: past maxInFlight requests, refuse before any token check, so
	// excess load costs as little as possible.
	if !reserve(&h.inFlight, h.maxInFlight) {
		RetrySoon(w)
		q.summarise(compile.CodeOverloaded.String(), http.StatusServiceUnavailable, compile.CodeOverloaded)
		return
	}
	defer h.inFlight.Add(-1)
	if !h.admitAddress(q) {
		return
	}
	q.pass(audit.StageIngress)
	if !h.runModules(q, r, module.Ingress, moduleView{path: r.URL.Path}) {
		return
	}
	g, path, ok := h.capture(q, r)
	if !ok {
		return
	}
	allow, rule, hops, ok := h.route(q, r, g, path)
	if !ok {
		return
	}
	roles, ok := h.identify(q, r, g, rule, path, credentials)
	if !ok {
		return
	}
	if !h.limit(q, rule) || !h.runModules(q, r, module.Traffic, moduleView{path: path, rule: rule, roles: roles}) {
		return
	}
	if !h.check(q, r, body, rule, moduleView{path: path, rule: rule, roles: roles}) {
		return
	}

	// The API's forward rule rewrites the path only now, after every decision
	// was made on the inbound path; a rewritten path that is not canonical
	// is never forwarded.
	destination, ok := rule.Destination(path)
	if !ok {
		q.reject(audit.StageBind, http.StatusBadRequest, compile.CodeNotCanonical)
		return
	}
	if destination.Path() != path {
		q.event.ForwardedPath = destination.Path()
	}

	if hops.apply(q, r, allow) {
		return
	}

	h.send(q, r, g, rule, roles, destination)
}

// receive refuses a request no policy can act on and reads its body within
// the global ceiling; it reports whether the request goes on.
func (h *Handler) receive(q *request, r *http.Request) ([]byte, bool) {
	if reason := h.ingressRefusal(r); reason == reasonTooLarge {
		q.summarise(reason, http.StatusRequestEntityTooLarge, compile.CodeTooLarge)
		return nil, false
	} else if reason != "" {
		q.summarise(reason, http.StatusBadRequest, compile.CodeBadRequest)
		return nil, false
	}
	// The body is read, within the global ceiling, before an in-flight slot
	// is taken: a slow upload holds only its own connection (bounded by
	// data.max_connections and read_timeout), never a slot other clients need.
	body, refused := bufferBody(r, h.maxBodyBytes)
	if refused != nil {
		q.summarise(refused.reason, refused.status, refused.code)
		return nil, false
	}
	q.unread = nil
	return body, true
}

// capture takes the single generation and the keys used for every later
// decision and the request's canonical path; it reports whether the request
// goes on.
func (h *Handler) capture(q *request, r *http.Request) (*compile.Generation, string, bool) {
	g := h.authority.Current()
	if g == nil || h.held.Load() {
		q.reject(audit.StageCapture, http.StatusServiceUnavailable, compile.CodeUnavailable)
		return nil, "", false
	}
	// A generation past its earliest deadline (a provisional base's or an
	// override's) admits nothing, even if the controller's timer is late; the
	// controller is asked to end what expired now.
	// Lapsed reads the trusted clock only for a generation with a deadline.
	if g.Lapsed(h.authority.Clock()) {
		h.authority.Expired(g)
		q.reject(audit.StageCapture, http.StatusServiceUnavailable, compile.CodeUnavailable)
		return nil, "", false
	}
	q.keys = h.authority.Keys()
	q.event.Generation, q.event.Profile, q.event.Revision, q.event.Overrides = g.ID(), g.Profile(), g.Revision(), g.Overrides()
	q.pass(audit.StageCapture)
	fault.SignalCapture(r.URL.Path, g.ID())

	path, ok := compile.CanonicalPath(r)
	if !ok {
		q.reject(audit.StageCanonical, http.StatusBadRequest, compile.CodeBadRequest)
		return nil, "", false
	}
	q.pass(audit.StageCanonical)
	return g, path, true
}

// route finds the request's operation, checks its address and access, and
// reads Max-Forwards for applying after admission. It returns the target's
// Allow field and reports whether the request goes on.
func (h *Handler) route(q *request, r *http.Request, g *compile.Generation, path string) (string, *compile.Rule, maxForwards, bool) {
	inbound := compile.Inbound{Host: r.Host, Header: r.Header}
	if isPreflight(r) && h.preflight(q, g, path, inbound) {
		return "", nil, maxForwards{}, false
	}
	// The routing and permission order is the generation's, shared with the
	// access checker and the impact preview (compile.Route, Enter, Admit).
	t, rule, code := g.Route(path, r.Method, inbound)
	if t == nil {
		q.reject(audit.StageRoute, http.StatusNotFound, code)
		return "", nil, maxForwards{}, false
	}
	var hops maxForwards
	if r.Method == http.MethodOptions {
		parsed, err := parseMaxForwards(r)
		if err != nil {
			q.event.Reason = compile.CodeHops.String()
			q.reject(audit.StageRoute, http.StatusBadRequest, compile.CodeBadRequest)
			return "", nil, maxForwards{}, false
		}
		hops = parsed
	}
	if rule == nil {
		q.w.Header().Set("Allow", t.Allow())
		q.reject(audit.StageRoute, http.StatusMethodNotAllowed, code)
		return "", nil, maxForwards{}, false
	}
	q.event.Operation, q.event.API, q.event.Upstream = rule.Operation(), rule.API(), rule.Upstream()
	// From here every answer, refusals included, carries the API's browser
	// access and response headers.
	q.w = newAPIWriter(q.w, rule, r)
	entry := rule.Enter(q.addr)
	if entry == compile.CodeAddress {
		q.reject(audit.StageRoute, http.StatusForbidden, entry)
		return "", nil, maxForwards{}, false
	}
	q.pass(audit.StageRoute)
	if entry != compile.CodeNone {
		q.reject(audit.StageAccess, http.StatusForbidden, entry)
		return "", nil, maxForwards{}, false
	}
	q.pass(audit.StageAccess)
	return t.Allow(), rule, hops, true
}

// identify authenticates and authorises every operation not declared
// public. Roles come only from verified claims and are filtered through the
// declared roles of the one captured generation. It reports whether the
// request goes on.
func (h *Handler) identify(q *request, r *http.Request, g *compile.Generation, rule *compile.Rule, path string, credentials []string) ([]string, bool) {
	if rule.Public() {
		q.event.Stages[audit.StageJWT] = audit.StageNotApplicable
		q.event.Stages[audit.StageRBAC] = audit.StageNotApplicable
		view := moduleView{path: path, rule: rule}
		return nil, h.runModules(q, r, module.Identity, view) && h.runModules(q, r, module.Authorise, view)
	}
	q.event.SetIdentityKnown(true)
	token, reason := bearerToken(credentials)
	var verified verifiedToken
	if reason == "" {
		verified, reason = q.keys.Verifier.verify(token, time.Now())
		q.event.Subject = verified.subject
	}
	if reason != "" {
		q.event.Reason = reason
		q.w.Header().Set("WWW-Authenticate", "Bearer")
		q.reject(audit.StageJWT, http.StatusUnauthorized, compile.CodeUnauthenticated)
		return nil, false
	}
	q.pass(audit.StageJWT)
	if !h.runModules(q, r, module.Identity, moduleView{path: path, rule: rule}) {
		return nil, false
	}
	blocked := h.authority.Blocked()
	if blocked == nil {
		q.reject(audit.StageRBAC, http.StatusServiceUnavailable, compile.CodeUnavailable)
		return nil, false
	}
	roles, ignored, reason := g.Admit(verified.roles, rule, func() bool {
		_, found := blocked.Find(q.event.Subject)
		return found
	})
	q.event.Roles, q.event.IgnoredRoles = roles, ignored
	switch reason {
	case "":
	case compile.CodeBlocked.String():
		q.event.Reason = reason
		q.reject(audit.StageRBAC, http.StatusForbidden, compile.CodeBlocked)
		return nil, false
	default:
		q.event.Reason = reason
		q.reject(audit.StageRBAC, http.StatusForbidden, compile.CodeForbidden)
		return nil, false
	}
	q.pass(audit.StageRBAC)
	return roles, h.runModules(q, r, module.Authorise, moduleView{path: path, rule: rule, roles: roles})
}

// check applies the operation's body declaration and its header and body
// schemas; it reports whether the request goes on.
func (h *Handler) check(q *request, r *http.Request, body []byte, rule *compile.Rule, view moduleView) bool {
	document, refused := readBody(r, body, rule.Body())
	if refused != nil {
		q.event.Reason = refused.reason
		q.reject(audit.StageBody, refused.status, refused.code)
		return false
	}
	q.pass(audit.StageBody)

	if rule.Body() == nil && rule.Headers() == nil {
		q.event.Stages[audit.StageValidation] = audit.StageNotApplicable
	} else {
		if reason := ValidateRequest(r.Header, document, rule); reason != "" {
			q.event.Reason = reason
			q.reject(audit.StageValidation, http.StatusBadRequest, compile.CodeBadRequest)
			return false
		}
		q.pass(audit.StageValidation)
	}
	return h.runModules(q, r, module.Validate, view)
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
