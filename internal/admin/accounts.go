// Admin API trust keys, blocked accounts and administrators.

package admin

import (
	"database/sql"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// handleJWKS serves the public key set of the identity assertion the gateway
// signs for upstreams (RFC 7517). It holds public keys only.
func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/jwk-set+json")
	if _, err := w.Write(s.jwks()); err != nil {
		panic(http.ErrAbortHandler)
	}
}

// handleKeys lists the trusted keys with how many tokens each verified since
// the gateway started and when it last did; counts only, no key material.
func (s *Server) handleKeys(w http.ResponseWriter, r *http.Request, who caller) {
	type keyReport struct {
		pipeline.KeyInfo
		Verified       uint64     `json:"verified"`
		LastVerifiedAt *time.Time `json:"last_verified_at"`
	}
	v := s.control.Verifier()
	items := make([]keyReport, 0, len(v.Keys()))
	for _, info := range v.Keys() {
		use := v.Use(info.Kid)
		report := keyReport{KeyInfo: info, Verified: use.Count()}
		if last := use.Last(); last != 0 {
			at := time.Unix(0, last).UTC()
			report.LastVerifiedAt = &at
		}
		items = append(items, report)
	}
	pipeline.WriteJSON(w, http.StatusOK, list{Items: items})
}

// noRequestBody refuses a body on a route that takes no input, so nothing a
// client sends is silently ignored.
func noRequestBody(w http.ResponseWriter, r *http.Request) bool {
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		adminError(w, http.StatusBadRequest, "bad_request", "")
		return false
	}
	return true
}

func (s *Server) handleReloadKeys(w http.ResponseWriter, r *http.Request, who caller) {
	if !noRequestBody(w, r) {
		return
	}
	key, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	t, ok := s.transition(w, r, who, key, store.KindReload, "keys", sql.NullInt64{}, nil)
	if !ok {
		return
	}
	body, status := s.control.ReloadKeys(r.Context(), t)
	pipeline.WriteJSON(w, status, body)
}

// handleProfiles lists the upstream TLS profiles: whether each pins a CA and
// holds a client certificate, and when that certificate expires. File paths
// and keys are never returned.
func (s *Server) handleProfiles(w http.ResponseWriter, r *http.Request, who caller) {
	network := s.control.Network()
	if network == nil {
		adminError(w, http.StatusServiceUnavailable, "gateway_unavailable", "")
		return
	}
	pipeline.WriteJSON(w, http.StatusOK, struct {
		Items any `json:"items"`
	}{network.Profiles()})
}

func (s *Server) handleBlockedAccounts(w http.ResponseWriter, r *http.Request, who caller) {
	current := s.control.Blocked()
	if current == nil {
		adminError(w, http.StatusServiceUnavailable, "gateway_unavailable", "")
		return
	}
	// The list is answered whole: it is the published set the gateway holds
	// in memory and checks on every request.
	type item struct {
		Subject   string    `json:"subject"`
		Reason    string    `json:"reason"`
		BlockedBy string    `json:"blocked_by"`
		BlockedAt time.Time `json:"blocked_at"`
		ETag      string    `json:"etag"`
	}
	items := make([]item, 0, current.Len())
	for entry := range current.All() {
		tag, err := store.BlockTag(entry)
		if err != nil {
			s.fail(w, r, &who, "gateway_unavailable", monitor.FailStore, err)
			return
		}
		items = append(items, item{Subject: entry.Subject, Reason: entry.Reason, BlockedBy: entry.BlockedBy, BlockedAt: entry.BlockedAt, ETag: tag})
	}
	slices.SortFunc(items, func(a, b item) int { return strings.Compare(a.Subject, b.Subject) })
	pipeline.WriteJSON(w, http.StatusOK, list{Items: items})
}

func (s *Server) handleBlockAccount(w http.ResponseWriter, r *http.Request, who caller) {
	subject := r.PathValue("subject")
	if !policy.IsSubjectID(subject) {
		adminError(w, http.StatusBadRequest, "bad_request", "subject")
		return
	}
	key, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	var request struct {
		Reason string `json:"reason"`
	}
	if !decodeBody(w, r, maxAdminBody, &request) {
		return
	}
	if !store.ValidBlockReason(request.Reason) {
		adminError(w, http.StatusBadRequest, "bad_request", "reason")
		return
	}
	t, ok := s.transition(w, r, who, key, store.KindAccountBlock, subject, sql.NullInt64{}, request)
	if !ok {
		return
	}
	body, status := s.control.Block(r.Context(), t, request.Reason)
	pipeline.WriteJSON(w, status, body)
}

func (s *Server) handleUnblockAccount(w http.ResponseWriter, r *http.Request, who caller) {
	subject := r.PathValue("subject")
	if !policy.IsSubjectID(subject) {
		adminError(w, http.StatusBadRequest, "bad_request", "subject")
		return
	}
	if !noRequestBody(w, r) {
		return
	}
	key, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	t, match, ok := s.unblock(w, r, who, key, store.KindAccountUnblock, subject)
	if !ok {
		return
	}
	body, status := s.control.Unblock(r.Context(), t, match)
	pipeline.WriteJSON(w, status, body)
}

func (s *Server) handleAdministrators(w http.ResponseWriter, r *http.Request, who caller) {
	entries, err := s.store.Administrators(r.Context())
	if err != nil {
		s.fail(w, r, &who, "gateway_unavailable", monitor.FailStore, err)
		return
	}
	type view struct {
		Name        string   `json:"name"`
		Permissions []string `json:"permissions"`
		Status      string   `json:"status"`
	}
	items := []view{}
	for _, entry := range entries {
		items = append(items, view{Name: entry.Name, Permissions: entry.Permissions.Names(), Status: entry.Status})
	}
	pipeline.WriteJSON(w, http.StatusOK, list{Items: items})
}
