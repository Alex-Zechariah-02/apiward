// Admin API enrolment, sign-in, session and password handlers.

package admin

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/session"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// acquireHashing takes one of the bounded password-hashing slots.
func (s *Server) acquireHashing() bool {
	select {
	case s.hashing <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *Server) releaseHashing() { <-s.hashing }

func (s *Server) handleEnrol(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		s.refuse(w, r, http.StatusForbidden, "forbidden", "bad_origin", nil)
		return
	}
	var body struct {
		Name     string `json:"name"`
		Secret   string `json:"secret"`
		Password string `json:"password"`
	}
	if !decodeBody(w, r, maxAdminBody, &body) {
		return
	}
	if !store.IsAdminName(body.Name) {
		adminError(w, http.StatusBadRequest, "bad_request", "name")
		return
	}
	if !validPassword(body.Password) {
		adminError(w, http.StatusBadRequest, "bad_request", "password")
		return
	}
	if s.store == nil {
		adminError(w, http.StatusServiceUnavailable, "unavailable", "")
		return
	}
	now := time.Now()
	// Enrolment and password change share the sign-in counters, so guesses there are throttled too.
	try, reason := s.throttle.begin(body.Name, r, now)
	if reason != admitted {
		s.refuse(w, r, http.StatusTooManyRequests, "too_many_attempts", string(reason), nil)
		return
	}
	e, found, err := s.store.Enrolment(r.Context(), session.Hash(body.Secret))
	if err != nil {
		try.abandoned()
		s.fail(w, r, nil, "unavailable", monitor.FailStore, err)
		return
	}
	if !found || e.Name != body.Name || !now.Before(e.ExpiresAt) {
		try.failed(now)
		s.refuse(w, r, http.StatusUnauthorized, "unauthenticated", "enrolment_invalid", nil)
		return
	}
	if !s.acquireHashing() {
		try.abandoned()
		s.fail(w, r, nil, "busy", monitor.FailBusy, nil)
		return
	}
	passwordHash := hashPassword(body.Password)
	s.releaseHashing()

	outcome, status := s.control.Enrol(r.Context(), e, passwordHash)
	if status != http.StatusOK {
		try.abandoned()
		pipeline.WriteJSON(w, status, outcome)
		return
	}
	try.succeeded()
	pipeline.WriteJSON(w, http.StatusCreated, map[string]any{"name": e.Name, "permissions": e.Permissions.Names()})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		s.refuse(w, r, http.StatusForbidden, "forbidden", "bad_origin", nil)
		return
	}
	var body struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if !decodeBody(w, r, maxAdminBody, &body) {
		return
	}
	if s.store == nil {
		adminError(w, http.StatusServiceUnavailable, "unavailable", "")
		return
	}
	now := time.Now()
	try, reason := s.throttle.begin(body.Name, r, now)
	if reason != admitted {
		s.refuse(w, r, http.StatusTooManyRequests, "too_many_attempts", string(reason), nil)
		return
	}
	admin, found, err := s.store.Administrator(r.Context(), body.Name)
	if err != nil {
		try.abandoned()
		s.fail(w, r, nil, "unavailable", monitor.FailStore, err)
		return
	}

	// An unknown or quarantined name is verified against a dummy hash, so the
	// answer and its timing are the same as for a wrong password.
	active := found && admin.Status == store.AdminActive
	if !s.acquireHashing() {
		try.abandoned()
		s.fail(w, r, nil, "busy", monitor.FailBusy, nil)
		return
	}
	// The dummy hash is made inside the slot: its first use runs argon2.
	encoded := admin.Password
	if !active {
		encoded = dummyHash()
	}
	verified := verifyPassword(encoded, body.Password) && active
	s.releaseHashing()
	if !verified {
		try.failed(now)
		s.refuse(w, r, http.StatusUnauthorized, "unauthenticated", "bad_credentials", nil)
		return
	}
	stale := errors.New("administrator credential changed")
	readError := errors.New("administrator read failed")
	token, created, err := s.sessions.Create(r.Context(), admin.Name, admin.Credential, now, func(ctx context.Context, created session.Session) error {
		current, found, err := s.store.Administrator(ctx, admin.Name)
		if err != nil {
			return errors.Join(readError, err)
		}
		if !found || current.Status != store.AdminActive || current.Credential != admin.Credential {
			return stale
		}
		return s.commitAudit(ctx, audit.Event{Kind: "admin.authenticated", Method: r.Method, Path: r.URL.Path, Actor: admin.Name, Session: created.Reference})
	})
	if err != nil {
		if errors.Is(err, stale) {
			try.failed(now)
			s.refuse(w, r, http.StatusUnauthorized, "unauthenticated", "bad_credentials", nil)
			return
		}
		try.abandoned()
		if errors.Is(err, session.ErrFull) {
			adminError(w, http.StatusServiceUnavailable, "session_limit", "")
			return
		}
		failure := monitor.FailAudit
		if errors.Is(err, readError) {
			failure = monitor.FailStore
		}
		s.fail(w, r, nil, "unavailable", failure, err)
		return
	}
	try.succeeded()
	// No Max-Age, as the session table decides the lifetime.
	http.SetCookie(w, newSessionCookie(token, 0))
	pipeline.WriteJSON(w, http.StatusCreated, sessionView(admin, created))
}

// commitAudit records e and waits for it to be durable, within the
// configured audit wait.
func (s *Server) commitAudit(ctx context.Context, e audit.Event) error {
	ctx, cancel := context.WithTimeout(ctx, s.config.AuditTimeout)
	defer cancel()
	return s.audit.Commit(ctx, e)
}

// sessionAnswer is the Admin API's view of a signed-in session. Its fields
// keep the sorted key order the earlier map encoding wrote.
type sessionAnswer struct {
	CSRF        string    `json:"csrf_token"`
	Expires     time.Time `json:"expires_at"`
	Name        string    `json:"name"`
	Permissions []string  `json:"permissions"`
}

func sessionView(admin store.Administrator, s session.Session) sessionAnswer {
	return sessionAnswer{CSRF: s.CSRF, Expires: s.Expires.UTC(), Name: admin.Name, Permissions: admin.Permissions.Names()}
}

func (s *Server) handleWhoAmI(w http.ResponseWriter, r *http.Request, who caller) {
	pipeline.WriteJSON(w, http.StatusOK, sessionView(who.admin, who.session))
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, who caller) {
	s.sessions.Revoke(who.token)
	s.audit.Record(audit.Event{Kind: "admin.logout", Method: r.Method, Path: r.URL.Path, Actor: who.admin.Name, Session: who.session.Reference})
	clearSessionCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, newSessionCookie("", -1))
}

// newSessionCookie is the session cookie holding value: host-only,
// HTTPS-only for browsers, hidden from scripts and never sent cross-site,
// whether it starts a session or clears one.
func newSessionCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: sessionCookie, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
}

// handlePassword changes the caller's own password after verifying the
// current one, and ends all of the caller's sessions.
func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request, who caller) {
	var body struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if !decodeBody(w, r, maxAdminBody, &body) {
		return
	}
	if !validPassword(body.New) {
		adminError(w, http.StatusBadRequest, "bad_request", "new_password")
		return
	}
	now := time.Now()
	try, reason := s.throttle.begin(who.admin.Name, r, now)
	if reason != admitted {
		s.refuse(w, r, http.StatusTooManyRequests, "too_many_attempts", string(reason), &who)
		return
	}
	if !s.acquireHashing() {
		try.abandoned()
		s.fail(w, r, &who, "busy", monitor.FailBusy, nil)
		return
	}
	verified := verifyPassword(who.admin.Password, body.Current)
	var passwordHash string
	if verified {
		passwordHash = hashPassword(body.New)
	}
	s.releaseHashing()
	if !verified {
		try.failed(now)
		s.refuse(w, r, http.StatusUnauthorized, "unauthenticated", "bad_credentials", &who)
		return
	}

	outcome, status := s.control.ChangePassword(r.Context(), who.admin, passwordHash)
	if status != http.StatusOK {
		try.abandoned()
		pipeline.WriteJSON(w, status, outcome)
		return
	}
	try.succeeded()
	clearSessionCookie(w)
	w.WriteHeader(http.StatusNoContent)
}
