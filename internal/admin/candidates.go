// Admin API candidate staging and confirmed activation handlers.

package admin

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// candidateView marks every candidate as not active: staging never changes
// the enforced policy.
type candidateView struct {
	store.CandidateRecord
	Active   bool            `json:"active"`
	Document json.RawMessage `json:"document,omitempty"`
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
		items = append(items, candidateView{CandidateRecord: record})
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
		pipeline.WriteJSON(w, http.StatusOK, candidateView{CandidateRecord: record, Document: record.Document})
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
	t, ok := s.transition(w, r, who, key, "candidate.create", "candidate", expected, compact.String())
	if !ok {
		return
	}
	outcome, status := s.control.StageCandidate(r.Context(), t, body.Policy)
	if status != http.StatusOK {
		pipeline.WriteJSON(w, status, outcome)
		return
	}
	// The candidate is committed: a failed or empty re-read (a newer draft
	// may already have deleted it) still answers 201, with the ID from the
	// receipt, so the client never retries a saved change.
	record, found, err := s.store.Candidate(r.Context(), outcome.Candidate)
	if err != nil {
		s.logger.Error("reading committed candidate", "error", err)
		s.observations.AdminFailed(monitor.FailStore)
	}
	if err != nil || !found {
		record = store.CandidateRecord{ID: outcome.Candidate}
	}
	pipeline.WriteJSON(w, http.StatusCreated, map[string]any{"receipt": outcome, "candidate": candidateView{CandidateRecord: record}})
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
	t, ok := s.transition(w, r, who, key, "candidate.withdraw", fmt.Sprintf("candidate %d", id), sql.NullInt64{}, nil)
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
	t, ok := s.transition(w, r, who, key, store.KindActivate, fmt.Sprintf("candidate %d", body.Candidate), expected, body)
	if !ok {
		return
	}
	outcome, status := s.control.Activate(r.Context(), t, body.Candidate, body.Checksum, body.ConfirmWithinSeconds)
	s.writePolicyOutcome(w, r, outcome, status)
}

// handleResolve confirms or rolls back the provisional revision named in the
// body.
func (s *Server) handleResolve(kind, disposition string) adminHandler {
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
		t, ok := s.transition(w, r, who, key, kind, fmt.Sprintf("revision %d", body.Revision), expected, body)
		if !ok {
			return
		}
		outcome, status := s.control.Resolve(r.Context(), t, body.Revision, disposition)
		s.writePolicyOutcome(w, r, outcome, status)
	}
}

// handleProvisional reports the current provisional base: its activation
// record, the generation serving it and every control target it changes
// relative to its rollback target.
func (s *Server) handleProvisional(w http.ResponseWriter, r *http.Request, who caller) {
	ctx := r.Context()
	a, err := s.store.Load(ctx)
	if err != nil {
		s.fail(w, r, &who, "unavailable", monitor.FailStore, err)
		return
	}
	w.Header().Set("ETag", policyETag(a.Confirmed))
	if a.Provisional == 0 {
		adminError(w, http.StatusNotFound, "no_provisional", "")
		return
	}
	record, found, err := s.store.Activation(ctx, store.ByRevision, a.Provisional)
	if err == nil && !found {
		err = fmt.Errorf("activation of revision %d missing", a.Provisional)
	}
	var before, after policy.Policy
	if err == nil {
		before, err = s.store.Policy(ctx, a.Confirmed, s.config.Limits)
	}
	if err == nil {
		after, err = s.store.Policy(ctx, a.Provisional, s.config.Limits)
	}
	if err != nil {
		s.fail(w, r, &who, "unavailable", monitor.FailStore, err)
		return
	}
	view := map[string]any{"activation": record, "changes": compile.PolicyChanges(before, after)}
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
