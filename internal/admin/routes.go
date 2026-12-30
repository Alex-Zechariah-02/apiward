// The Admin API's routes: the table of endpoints with the permission each
// needs, and the wrapper that authenticates, checks origin and CSRF, and
// records reads before a handler runs.

package admin

import (
	"context"
	"crypto/subtle"
	"net/http"
	"slices"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// Handler routes every Admin API endpoint behind the registration and the Host
// check.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/health", s.handleHealth)
	mux.HandleFunc("POST /admin/enrol", s.handleEnrol)
	mux.HandleFunc("POST /admin/session", s.handleLogin)
	if s.jwks != nil {
		// Public keys need no session: upstreams and operators fetch them.
		mux.HandleFunc("GET "+pipeline.JWKSPath, s.handleJWKS)
	}

	for _, entry := range []route{
		{"GET /admin/session", 0, byMethod, s.handleCaller},
		{"DELETE /admin/session", 0, byMethod, s.handleLogout},
		{"PUT /admin/password", 0, byMethod, s.handlePassword},
		{"GET /admin/status", store.PermRead, byMethod, s.handleStatus},
		{"GET /admin/policy", store.PermRead, byMethod, s.handlePolicy},
		{"GET /admin/revisions", store.PermRead, byMethod, s.handleRevisions},
		{"GET /admin/revisions/{id}", store.PermRead, byMethod, s.handleRevision},
		{"GET /admin/keys", store.PermRead, byMethod, s.handleKeys},
		{"POST /admin/keys/reload", store.PermManagePolicy, byMethod, s.handleReloadKeys},
		{"GET /admin/tls-profiles", store.PermRead, byMethod, s.handleProfiles},
		{"GET /admin/blocked-accounts", store.PermRead, byMethod, s.handleBlockedAccounts},
		{"PUT /admin/blocked-accounts/{subject}", store.PermManageSubjects, byMethod, s.handleBlockAccount},
		{"DELETE /admin/blocked-accounts/{subject}", store.PermManageSubjects, byMethod, s.handleUnblockAccount},
		{"GET /admin/blocked-addresses", store.PermRead, byMethod, s.handleBlockedAddresses},
		{"PUT /admin/blocked-addresses/{range}", store.PermManageSubjects, byMethod, s.handleBlockAddress},
		{"DELETE /admin/blocked-addresses/{range}", store.PermManageSubjects, byMethod, s.handleUnblockAddress},
		{"GET /admin/administrators", store.PermRead, byMethod, s.handleAdministrators},
		{"GET /admin/events", store.PermRead, byMethod, s.handleEvents},
		{"GET /admin/events/stream", store.PermRead, byMethod, s.handleEventStream},
		{"GET /admin/traffic", store.PermRead, byMethod, s.handleTraffic},
		{"GET /admin/limits", store.PermRead, byMethod, s.handleLimits},
		{"POST /admin/access-check", store.PermRead, asks, s.handleAccessCheck},
		{"GET /admin/advice", store.PermRead, byMethod, s.handleAdvice},
		{"GET /admin/alerts", store.PermRead, byMethod, s.handleAlerts},
		{"POST /admin/candidates/{id}/impact", store.PermRead, asks, s.handleImpact},
		{"GET /admin/candidates", store.PermRead, byMethod, s.handleCandidates},
		{"GET /admin/candidates/{id}", store.PermRead, byMethod, s.handleCandidate},
		{"POST /admin/candidates", store.PermManagePolicy, byMethod, s.handlePostCandidate},
		{"DELETE /admin/candidates/{id}", store.PermManagePolicy, byMethod, s.handleWithdrawCandidate},
		{"POST /admin/genesis", store.PermManagePolicy, byMethod, s.handleEstablish(controller.GenesisBase)},
		{"POST /admin/recovery-base", store.PermManagePolicy, byMethod, s.handleEstablish(controller.RecoveryBase)},
		{"GET /admin/provisional", store.PermRead, byMethod, s.handleProvisional},
		{"POST /admin/provisional", store.PermManagePolicy, byMethod, s.handleActivate},
		{"POST /admin/provisional/confirm", store.PermManagePolicy, byMethod, s.handleResolve(store.KindConfirm)},
		{"POST /admin/provisional/rollback", store.PermManagePolicy, byMethod, s.handleResolve(store.KindRollback)},
		{"GET /admin/activations", store.PermReadHistory, byMethod, s.handleActivations},
		{"GET /admin/overrides", store.PermRead, byMethod, s.handleOverrides},
		{"GET /admin/overrides/history", store.PermReadHistory, byMethod, s.handleOverrideHistory},
		{"GET /admin/overrides/{id}", store.PermRead, byMethod, s.handleOverride},
		{"POST /admin/overrides/validate", store.PermManagePolicy, asks, s.handleValidateOverride},
		{"POST /admin/overrides", store.PermManagePolicy, byMethod, s.handleCreateOverride},
		{"DELETE /admin/overrides/{id}", store.PermManagePolicy, byMethod, s.handleRevokeOverride},
		{"GET /admin/history", store.PermReadHistory, byMethod, s.handleHistory},
		{"GET /admin/history/{id}", store.PermReadHistory, byMethod, s.handleHistoryEntry},
		{"GET /admin/security-log", store.PermReadHistory, byMethod, s.handleSecurityLog},
	} {
		s.route(mux, entry)
	}
	if s.config.Profiling {
		s.route(mux, route{"GET /admin/profiles/{name}", store.PermAll, kept, s.handleProfile})
	}
	if s.ui != nil {
		// Only the page and its flat assets directory exist: no fallback page
		// can answer an unknown path, so an API path never receives HTML.
		mux.Handle("GET /{$}", s.ui)
		mux.Handle("GET /assets/{file}", s.ui)
	}
	registerTestRoutes(s, mux)
	return s.registered(s.checkHost(detachWrites(mux)))
}

// route is one authenticated endpoint: its pattern, the permission it needs
// (0: any administrator, for their own session), its effect and its
// handler.
type route struct {
	pattern  string
	required store.Permission
	effect   effect
	handler  adminHandler
}

// effect says how a route's requests are recorded.
type effect int

const (
	// byMethod records a safe method as a read and any other as a change.
	byMethod effect = iota
	// asks marks a POST that changes nothing, sent as POST only because its
	// question is a request body; it is recorded as a read like any GET.
	asks
	// kept marks a read whose record is saved before its handler runs, or the
	// read is refused; gateway.audit_ignore_reads cannot leave it out.
	kept
)

// route registers a handler that runs only for an authenticated administrator
// holding the required permission. A state-changing request also needs the
// admin origin and the session's CSRF token, and no read may come from another
// site.
func (s *Server) route(mux *http.ServeMux, entry route) {
	required, handler := entry.required, entry.handler
	mux.HandleFunc(entry.pattern, func(w http.ResponseWriter, r *http.Request) {
		who, ok := s.authenticate(w, r)
		if !ok {
			return
		}
		if unsafeMethod(r.Method) {
			if !s.sameOrigin(r) {
				s.refuse(w, r, http.StatusForbidden, "forbidden", "bad_origin", &who)
				return
			}
			token := r.Header.Get(csrfHeader)
			if subtle.ConstantTimeCompare([]byte(token), []byte(who.session.CSRF)) != 1 {
				s.refuse(w, r, http.StatusForbidden, "forbidden", "csrf", &who)
				return
			}
		} else if foreign(r) {
			s.refuse(w, r, http.StatusForbidden, "forbidden", "bad_origin", &who)
			return
		}
		if who.admin.Permissions&required != required {
			s.refuse(w, r, http.StatusForbidden, "forbidden", "permission", &who)
			return
		}
		quiet := entry.effect != kept && r.Method == http.MethodGet && slices.Contains(s.config.IgnoredReads, r.URL.Path)
		if (!unsafeMethod(r.Method) || entry.effect == asks) && !quiet {
			read := audit.Event{Kind: "admin.read", Method: r.Method, Path: r.URL.Path, Actor: who.admin.Name, Session: who.session.Reference}
			if entry.effect != kept {
				s.audit.Record(read)
			} else if err := s.commitRead(r.Context(), read); err != nil {
				s.fail(w, r, &who, "unavailable", monitor.FailAudit, err)
				return
			}
		}
		handler(w, r, who)
	})
}

// commitRead is commitAudit for a read: the wait outlasts a client that
// leaves, so an error is the log's own.
func (s *Server) commitRead(ctx context.Context, read audit.Event) error {
	ctx, cancel := outlast(ctx)
	defer cancel()
	return s.commitAudit(ctx, read)
}
