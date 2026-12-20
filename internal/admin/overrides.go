// Admin API temporary policy override handlers.

package admin

import (
	"database/sql"
	"net/http"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// overrideView is the wire form of one stored override, fixed apart from the
// record so a store change cannot silently rename an answer's keys.
type overrideView struct {
	ID         int64      `json:"id"`
	Type       string     `json:"type"`
	Control    string     `json:"control"`
	Operation  string     `json:"operation"`
	Role       string     `json:"role,omitempty"`
	Count      int64      `json:"count,omitempty"`
	Target     string     `json:"target"`
	Base       int64      `json:"base_revision"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	Actor      string     `json:"actor"`
	Creation   string     `json:"creation"`
	Status     string     `json:"status"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
	ResolvedBy string     `json:"resolved_by,omitempty"`
	Resolution string     `json:"resolution,omitempty"`
}

func overrideOf(o store.Override) overrideView {
	return overrideView{
		ID:         o.ID,
		Type:       o.Type,
		Control:    o.Control,
		Operation:  o.Operation,
		Role:       o.Role,
		Count:      o.Count,
		Target:     o.Target,
		Base:       o.Base,
		CreatedAt:  o.CreatedAt,
		ExpiresAt:  o.ExpiresAt,
		Actor:      o.Actor,
		Creation:   o.Creation,
		Status:     o.Status,
		ResolvedAt: o.ResolvedAt,
		ResolvedBy: o.ResolvedBy,
		Resolution: o.Resolution,
	}
}

// handleOverrides reports the overrides active now and the effective policy
// they belong to: the active base revision, the confirmed and provisional
// revisions and the serving generation, whose identity names the base and
// every applied override.
func (s *Server) handleOverrides(w http.ResponseWriter, r *http.Request, who caller) {
	g, a, err := s.control.Capture(r.Context())
	if err != nil {
		s.fail(w, r, &who, "unavailable", monitor.FailStore, err)
		return
	}
	if g == nil {
		a, err = s.store.Load(r.Context())
		if err != nil {
			s.fail(w, r, &who, "unavailable", monitor.FailStore, err)
			return
		}
	}
	overrides := make([]overrideView, 0, len(a.Overrides))
	for _, o := range a.Overrides {
		overrides = append(overrides, overrideOf(o))
	}
	view := map[string]any{
		"revision":  a.Revision,
		"confirmed": a.Confirmed,
		"overrides": overrides,
	}
	if a.Provisional != 0 {
		view["provisional"] = a.Provisional
	}
	if g != nil {
		view["generation"] = g.ID()
		view["generation_overrides"] = append([]int64{}, g.Overrides()...)
	}
	w.Header().Set("ETag", policyETag(a.Confirmed))
	pipeline.WriteJSON(w, http.StatusOK, view)
}

func (s *Server) handleOverride(w http.ResponseWriter, r *http.Request, who caller) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	o, found, err := s.store.Override(r.Context(), id)
	switch {
	case err != nil:
		s.fail(w, r, &who, "unavailable", monitor.FailStore, err)
	case !found:
		adminError(w, http.StatusNotFound, "not_found", "")
	default:
		pipeline.WriteJSON(w, http.StatusOK, overrideOf(o))
	}
}

// handleOverrideHistory lists every override with its final disposition.
func (s *Server) handleOverrideHistory(w http.ResponseWriter, r *http.Request, who caller) {
	after, limit, _, ok := page(w, r)
	if !ok {
		return
	}
	cursor, ok := numericCursor(w, after)
	if !ok {
		return
	}
	rows, err := s.store.Overrides(r.Context(), cursor, limit+1)
	if err != nil {
		s.fail(w, r, &who, "unavailable", monitor.FailStore, err)
		return
	}
	records, next := lookahead(rows, limit, func(o store.Override) int64 { return o.ID })
	items := make([]overrideView, 0, len(records))
	for _, o := range records {
		items = append(items, overrideOf(o))
	}
	pipeline.WriteJSON(w, http.StatusOK, list{Items: items, Next: next})
}

// handleValidateOverride answers whether a proposed override would be
// created now. Nothing is created or recorded in the history.
func (s *Server) handleValidateOverride(w http.ResponseWriter, r *http.Request, who caller) {
	expected, ok := ifMatch(w, r)
	if !ok {
		return
	}
	var request controller.OverrideRequest
	if !decodeBody(w, r, maxAdminBody, &request) {
		return
	}
	outcome, status := s.control.ValidateOverride(r.Context(), who.admin.Name, expected.Int64, request)
	pipeline.WriteJSON(w, status, outcome)
}

// handleCreateOverride creates a temporary override of the confirmed base.
// The If-Match precondition names the confirmed revision the administrator
// saw.
func (s *Server) handleCreateOverride(w http.ResponseWriter, r *http.Request, who caller) {
	expected, ok := ifMatch(w, r)
	if !ok {
		return
	}
	key, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	var request controller.OverrideRequest
	if !decodeBody(w, r, maxAdminBody, &request) {
		return
	}
	t, ok := s.transition(w, r, who, key, store.KindCreate, store.TargetOverride, expected, request)
	if !ok {
		return
	}
	outcome, status := s.control.CreateOverride(r.Context(), t, request)
	switch status {
	case http.StatusOK:
		status = http.StatusCreated
	case http.StatusPreconditionFailed:
		if err := s.staleETag(w, r); err != nil {
			s.fail(w, r, &who, "unavailable", monitor.FailStore, err)
			return
		}
	}
	pipeline.WriteJSON(w, status, outcome)
}

// handleRevokeOverride ends one active override.
func (s *Server) handleRevokeOverride(w http.ResponseWriter, r *http.Request, who caller) {
	id, ok := pathID(w, r)
	if !ok || !noRequestBody(w, r) {
		return
	}
	key, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	t, ok := s.transition(w, r, who, key, store.KindRevoke, store.Target(store.TargetOverride, id), sql.NullInt64{}, nil)
	if !ok {
		return
	}
	outcome, status := s.control.RevokeOverride(r.Context(), t, id)
	pipeline.WriteJSON(w, status, outcome)
}
