// Candidate staging and withdrawal.

package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// StageCandidate validates a complete policy with the canonical compiler and
// stores it as an immutable candidate. Nothing is published: the effective
// policy and its generation are unchanged.
func (c *Controller) StageCandidate(ctx context.Context, t store.TransitionRecord, document []byte) (Outcome, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock.Now()
	if !c.ready() {
		return c.unavailableOutcome(t.ID, t.Actor)
	}
	if result, status, done := c.replay(ctx, t); done {
		return result, status
	}

	a, err := c.store.Load(ctx)
	if err != nil {
		return c.storeFailure(t.ID, err)
	}
	var parent int64
	if a.Mode == store.ModeNormal {
		parent = a.Confirmed
	}
	if t.Expected.Int64 != parent {
		return c.reject(ctx, t, reasonPrecondition, "", now)
	}
	policy, err := policy.DecodePolicyWith(document, c.config.Limits, c.config.Modules)
	if err == nil {
		err = policy.CheckReserved()
	}
	if err == nil {
		var g *compile.Generation
		if g, err = compile.CompileWith(policy, 0, time.Time{}, c.config.Limits, c.config.Modules); err == nil {
			err = g.CheckNetwork(c.Network())
		}
	}
	if err != nil {
		code, field := policyRejection(err)
		return c.reject(ctx, t, code, field, now)
	}

	if err := c.commitAudit(ctx, audit.Event{Kind: audit.TransitionIntent, Transition: t.ID, Actor: t.Actor}); err != nil {
		return auditUnavailable(t.ID)
	}
	canonical, err := json.Marshal(policy)
	if err != nil {
		return c.commitFailure(ctx, t.ID, fmt.Errorf("encoding policy: %w", err))
	}
	record := store.CandidateRecord{Parent: parent, Document: canonical, Checksum: store.DocumentChecksum(canonical), DenyAll: compile.DenyAll(policy), Actor: t.Actor}
	id, err := c.store.CommitCandidate(ctx, t, record, now)
	if err != nil {
		return c.commitFailure(ctx, t.ID, err)
	}
	fault.CrashPoint("candidate-" + fault.AfterCommit)
	t.Candidate = id
	result := committedReceipt(t, nil, nil, "")
	return c.finish(ctx, result, audit.Event{Kind: audit.TransitionCommitted, Transition: t.ID, Actor: t.Actor})
}

// WithdrawCandidate marks a validated candidate withdrawn.
func (c *Controller) WithdrawCandidate(ctx context.Context, t store.TransitionRecord, id int64) (Outcome, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock.Now()
	if !c.ready() {
		return c.unavailableOutcome(t.ID, t.Actor)
	}
	if result, status, done := c.replay(ctx, t); done {
		return result, status
	}

	record, found, err := c.store.Candidate(ctx, id)
	switch {
	case err != nil:
		return c.storeFailure(t.ID, err)
	case !found:
		return c.reject(ctx, t, reasonNotFound, "", now)
	case record.Status != store.CandidateValidated:
		return c.reject(ctx, t, reasonCandidateUnavailable, "", now)
	}
	if err := c.commitAudit(ctx, audit.Event{Kind: audit.TransitionIntent, Transition: t.ID, Actor: t.Actor}); err != nil {
		return auditUnavailable(t.ID)
	}
	if err := c.store.CommitWithdrawal(ctx, t, id, now); err != nil {
		return c.commitFailure(ctx, t.ID, err)
	}
	t.Candidate = id
	result := committedReceipt(t, nil, nil, "")
	return c.finish(ctx, result, audit.Event{Kind: audit.TransitionCommitted, Transition: t.ID, Actor: t.Actor})
}
