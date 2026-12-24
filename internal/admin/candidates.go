// Admin API candidate staging and confirmed activation handlers.

package admin

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

type candidateView struct {
	ID        int64           `json:"id"`
	Parent    int64           `json:"parent,omitempty"`
	Checksum  string          `json:"checksum"`
	DenyAll   bool            `json:"deny_all"`
	Status    string          `json:"status"`
	Actor     string          `json:"actor"`
	CreatedAt time.Time       `json:"created_at"`
	Document  json.RawMessage `json:"document,omitempty"`
}

func view(c store.CandidateRecord, document json.RawMessage) candidateView {
	return candidateView{
		ID:        c.ID,
		Parent:    c.Parent,
		Checksum:  c.Checksum,
		DenyAll:   c.DenyAll,
		Status:    c.Status,
		Actor:     c.Actor,
		CreatedAt: c.CreatedAt,
		Document:  document,
	}
}

func (s *Server) handleCandidates(w http.ResponseWriter, r *http.Request, who caller) {
	after, limit, _, ok := page(w, r)
	if !ok {
		return
	}
	cursor, ok := numericCursor(w, after)
	if !ok {
		return
	}
	rows, err := s.store.Candidates(r.Context(), cursor, limit+1)
	if err != nil {
		s.fail(w, r, &who, "unavailable", monitor.FailStore, err)
		return
	}
	records, next := lookahead(rows, limit, func(c store.CandidateRecord) int64 { return c.ID })
	items := make([]candidateView, 0, len(records))
	for _, record := range records {
		items = append(items, view(record, nil))
	}
	pipeline.WriteJSON(w, http.StatusOK, list{Items: items, Next: next})
}

func (s *Server) handleCandidate(w http.ResponseWriter, r *http.Request, who caller) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	record, found, err := s.store.Candidate(r.Context(), id)
	switch {
	case err != nil:
		s.fail(w, r, &who, "unavailable", monitor.FailStore, err)
	case !found:
		adminError(w, http.StatusNotFound, "not_found", "")
	default:
		pipeline.WriteJSON(w, http.StatusOK, view(record, record.Document))
	}
}

// handlePostCandidate validates and stores a complete policy candidate. The
// If-Match precondition names the confirmed revision it was prepared against.
func (s *Server) handlePostCandidate(w http.ResponseWriter, r *http.Request, who caller) {
	expected, ok := ifMatch(w, r)
	if !ok {
		return
	}
	key, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	var body struct {
		Policy json.RawMessage `json:"policy"`
	}
	if !decodeBody(w, r, s.policyBody(), &body) {
		return
	}
	var compact bytes.Buffer
	if json.Compact(&compact, body.Policy) != nil {
		adminError(w, http.StatusBadRequest, "bad_request", "")
		return
	}
	t, ok := s.transition(w, r, who, key, store.KindStage, store.TargetCandidate, expected, compact.String())
	if !ok {
		return
	}
	outcome, status := s.control.StageCandidate(r.Context(), t, body.Policy)
	if status != http.StatusOK {
		pipeline.WriteJSON(w, status, outcome)
		return
	}
	// The candidate is committed: a failed or empty re-read (a newer draft
	// may already have deleted it) still answers 201, with the ID in the
	// receipt, so the client never retries a saved change. The record is then
	// null: its stored facts are unknown.
	var candidate *candidateView
	record, found, err := s.store.Candidate(r.Context(), outcome.Candidate)
	if err != nil {
		s.logger.Error("reading committed candidate", "error", err)
		s.observations.AdminFailed(monitor.FailStore)
	}
	if err == nil && found {
		read := view(record, nil)
		candidate = &read
	}
	pipeline.WriteJSON(w, http.StatusCreated, map[string]any{"receipt": outcome, "candidate": candidate})
}

func (s *Server) handleWithdrawCandidate(w http.ResponseWriter, r *http.Request, who caller) {
	id, ok := pathID(w, r)
	if !ok || !noRequestBody(w, r) {
		return
	}
	key, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	t, ok := s.transition(w, r, who, key, store.KindWithdraw, store.Target(store.TargetCandidate, id), sql.NullInt64{}, nil)
	if !ok {
		return
	}
	outcome, status := s.control.WithdrawCandidate(r.Context(), t, id)
	pipeline.WriteJSON(w, status, outcome)
}

// handleEstablish confirms a deny-all candidate as the first base (genesis)
// or the base that ends a recovery. The checksum shows the administrator
// confirmed the exact document.
func (s *Server) handleEstablish(kind controller.BaseKind) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, who caller) {
		var body struct {
			Candidate int64  `json:"candidate"`
			Checksum  string `json:"checksum"`
		}
		if !decodeBody(w, r, maxAdminBody, &body) {
			return
		}
		outcome, status := s.control.EstablishBase(r.Context(), kind, who.admin.Name, body.Candidate, body.Checksum)
		pipeline.WriteJSON(w, status, outcome)
	}
}

// handleActivate makes a staged candidate the provisional active base. The
// If-Match precondition names the confirmed revision that becomes the
// rollback target; the checksum shows the administrator chose the exact
// document.
func (s *Server) handleActivate(w http.ResponseWriter, r *http.Request, who caller) {
	expected, ok := ifMatch(w, r)
	if !ok {
		return
	}
	key, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	var body struct {
		Candidate            int64  `json:"candidate"`
		Checksum             string `json:"checksum"`
		ConfirmWithinSeconds int64  `json:"confirm_within_seconds"`
	}
	if !decodeBody(w, r, maxAdminBody, &body) {
		return
	}
	t, ok := s.transition(w, r, who, key, store.KindActivate, store.Target(store.TargetCandidate, body.Candidate), expected, body)
	if !ok {
		return
	}
	outcome, status := s.control.Activate(r.Context(), t, body.Candidate, body.Checksum, body.ConfirmWithinSeconds)
	// An activation leaves the confirmed revision as it was.
	s.writePolicyOutcome(w, r, outcome, status, outcome.RollbackTarget)
}

// handleResolve confirms or rolls back the provisional revision named in the
// body.
func (s *Server) handleResolve(kind string) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, who caller) {
		expected, ok := ifMatch(w, r)
		if !ok {
			return
		}
		key, ok := idempotencyKey(w, r)
		if !ok {
			return
		}
		var body struct {
			Revision int64 `json:"revision"`
		}
		if !decodeBody(w, r, maxAdminBody, &body) {
			return
		}
		t, ok := s.transition(w, r, who, key, kind, store.Target(store.TargetRevision, body.Revision), expected, body)
		if !ok {
			return
		}
		outcome, status := s.control.Resolve(r.Context(), t, body.Revision)
		s.writePolicyOutcome(w, r, outcome, status, outcome.Revision)
	}
}

// handleProvisional reports the current provisional base: its activation
// record, the generation serving it and every control target it changes
// relative to its rollback target.
func (s *Server) handleProvisional(w http.ResponseWriter, r *http.Request, who caller) {
	ctx := r.Context()
	a, record, found, err := s.store.LoadProvisional(ctx)
	if err != nil {
		s.fail(w, r, &who, "unavailable", monitor.FailStore, err)
		return
	}
	w.Header().Set("ETag", policyETag(a.Confirmed))
	if a.Provisional == 0 {
		adminError(w, http.StatusNotFound, "no_provisional", "")
		return
	}
	if !found {
		err = fmt.Errorf("activation of revision %d missing", a.Provisional)
	}
	var before, after policy.Policy
	if err == nil {
		before, err = controller.StoredPolicy(ctx, s.store, a.Confirmed, s.config.Limits, s.modules)
	}
	if err == nil {
		after, err = controller.StoredPolicy(ctx, s.store, a.Provisional, s.config.Limits, s.modules)
	}
	var changes []compile.ControlChange
	if err == nil {
		changes, err = compile.PolicyChanges(before, after)
	}
	if err != nil {
		s.fail(w, r, &who, "unavailable", monitor.FailStore, err)
		return
	}
	view := map[string]any{"activation": record, "changes": changes}
	if g := s.control.Current(); g != nil && g.Revision() == a.Provisional {
		view["generation"] = g.ID()
	}
	pipeline.WriteJSON(w, http.StatusOK, view)
}

// handleActivations lists every provisional base with its final disposition.
func (s *Server) handleActivations(w http.ResponseWriter, r *http.Request, who caller) {
	after, limit, _, ok := page(w, r)
	if !ok {
		return
	}
	cursor, ok := numericCursor(w, after)
	if !ok {
		return
	}
	rows, err := s.store.Activations(r.Context(), cursor, limit+1)
	if err != nil {
		s.fail(w, r, &who, "unavailable", monitor.FailStore, err)
		return
	}
	items, next := lookahead(rows, limit, func(a store.ActivationRecord) int64 { return a.Revision })
	pipeline.WriteJSON(w, http.StatusOK, list{Items: items, Next: next})
}
