// Recovery base, confirmed activation and resolution.

package controller

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// BaseKind names the base EstablishBase confirms: the first one (genesis) or
// the one that ends a recovery.
type BaseKind string

const (
	GenesisBase  BaseKind = store.KindGenesis
	RecoveryBase BaseKind = store.KindRecovery
)

// EstablishBase confirms a validated deny-all candidate as the first
// confirmed base of an installation (genesis) or as the base that ends a
// declared recovery. Each has one server-chosen identity, so a retried or
// duplicated request can never create a second base.
func (c *Controller) EstablishBase(ctx context.Context, base BaseKind, actor string, candidate int64, checksum string) (Outcome, int) {
	if base != GenesisBase && base != RecoveryBase {
		panic(fmt.Sprintf("controller: unknown base kind %q", base))
	}
	kind := string(base)
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock.Now()
	if !c.ready() {
		return c.unavailableOutcome(kind, actor)
	}
	a, err := c.store.Load(ctx)
	if err != nil {
		return c.storeFailure(kind, err)
	}

	t := store.TransitionRecord{ID: store.IDGenesis.ID(a.Installation), Kind: store.KindGenesis, Actor: actor, Target: fmt.Sprintf("candidate %d", candidate)}
	requiredMode := store.ModeBootstrap
	if kind == store.KindRecovery {
		t.ID, t.Kind = store.IDRecovery.ID(a.Episode), store.KindRecovery
		requiredMode = store.ModeRecovery
	}
	if t.Digest, err = store.Digest(t.Kind, t.Target, sql.NullInt64{}, checksum); err != nil {
		return c.storeFailure(kind, err)
	}
	if result, status, done := c.replay(ctx, t); done {
		return result, status
	}
	// No override may be active when a base is established: none exists
	// before genesis, and a declared restore quarantines every one.
	if a.Mode != requiredMode || (kind == store.KindRecovery && a.Episode == "") || len(a.Overrides) > 0 {
		return c.reject(ctx, t, reasonInvalidState, "", now)
	}

	record, found, err := c.store.Candidate(ctx, candidate)
	switch {
	case err != nil:
		return c.storeFailure(t.ID, err)
	case !found:
		return c.reject(ctx, t, reasonNotFound, "", now)
	case record.Status != store.CandidateValidated:
		return c.reject(ctx, t, reasonCandidateUnavailable, "", now)
	case record.Checksum != checksum:
		return c.reject(ctx, t, reasonPrecondition, "checksum", now)
	case store.DocumentChecksum(record.Document) != record.Checksum:
		return c.reject(ctx, t, reasonCandidateIntegrity, "", now)
	}
	policy, err := policy.DecodePolicyWith(record.Document, c.config.Limits, c.config.Modules)
	if err != nil {
		code, field := policyRejection(err)
		return c.reject(ctx, t, code, field, now)
	}
	if !compile.DenyAll(policy) {
		return c.reject(ctx, t, "NOT_DENY_ALL", "", now)
	}
	change := store.RevisionChange{Origin: t.Kind, Actor: actor, Mode: store.ModeNormal, Candidate: candidate}
	return c.publish(ctx, t, policy, change, nil, now)
}

// Activate makes a validated candidate the provisional active base. The
// candidate must have been prepared against the current confirmed revision,
// which becomes its rollback target, and its checksum must match the one the
// administrator confirmed. It is decoded and compiled again in full before
// anything is committed. Its deadline is persisted with the activation, so a
// restart can neither extend nor forget it, and it is never extended.
func (c *Controller) Activate(ctx context.Context, t store.TransitionRecord, candidate int64, checksum string, seconds int64) (Outcome, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now, keep := c.clock.DeadlineNow()
	if !c.ready() {
		return c.unavailableOutcome(t.ID, t.Actor)
	}
	if result, status, done := c.replay(ctx, t); done {
		return result, status
	}
	// Overrides that have expired by now must not block the candidate.
	a, settled, err := c.prepare(ctx, now)
	if !settled {
		return c.unavailableOutcome(t.ID, t.Actor)
	}
	if err != nil {
		return c.storeFailure(t.ID, err)
	}
	t.Candidate = candidate
	switch {
	case a.Mode != store.ModeNormal:
		return c.reject(ctx, t, reasonInvalidState, "", now)
	case a.Provisional != 0:
		return c.reject(ctx, t, reasonProvisionalActive, "", now)
	case a.Confirmed != t.Expected.Int64:
		return c.reject(ctx, t, reasonPrecondition, "", now)
	case seconds < minConfirmSeconds || seconds > MaxConfirmSeconds:
		return c.reject(ctx, t, "INVALID_DEADLINE", "confirm_within_seconds", now)
	}

	record, found, err := c.store.Candidate(ctx, candidate)
	switch {
	case err != nil:
		return c.storeFailure(t.ID, err)
	case !found:
		return c.reject(ctx, t, reasonNotFound, "", now)
	case record.Status != store.CandidateValidated:
		return c.reject(ctx, t, reasonCandidateUnavailable, "", now)
	case record.Parent != a.Confirmed:
		return c.reject(ctx, t, reasonCandidateStale, "", now)
	case record.Checksum != checksum:
		return c.reject(ctx, t, reasonPrecondition, "checksum", now)
	case store.DocumentChecksum(record.Document) != record.Checksum:
		return c.reject(ctx, t, reasonCandidateIntegrity, "", now)
	}
	policy, err := policy.DecodePolicyWith(record.Document, c.config.Limits, c.config.Modules)
	if err != nil {
		code, field := policyRejection(err)
		return c.reject(ctx, t, code, field, now)
	}
	// A candidate may not change or invalidate an active override; one that
	// leaves every override's targets alone becomes provisional with them.
	if result, status, conflict := c.rejectConflict(ctx, t, a, policy, now); conflict {
		return result, status
	}

	// The database keeps milliseconds, so the running deadline and the one a
	// restart reads are the same instant.
	deadline := time.UnixMilli(now.Add(time.Duration(seconds) * time.Second).UnixMilli())
	change := store.RevisionChange{Parent: a.Confirmed, Origin: store.KindPublish, Actor: t.Actor, Deadline: deadline, Mode: store.ModeNormal, Candidate: candidate}
	result, status := c.publish(ctx, t, policy, change, a.Overrides, now)
	if result.Outcome == store.OutcomeCommitted {
		keep()
	}
	return result, status
}

// Resolve confirms or rolls back the current provisional base, as t's kind
// says, on an administrator's explicit request. The request names the provisional
// revision it means and the confirmed revision it was prepared against; a
// request for any other state is refused. At or after the deadline neither is
// possible: the request is refused and the automatic rollback runs instead,
// however late its timer is.
func (c *Controller) Resolve(ctx context.Context, t store.TransitionRecord, provisional int64) (Outcome, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock.Now()
	if !c.ready() {
		return c.unavailableOutcome(t.ID, t.Actor)
	}
	if result, status, done := c.replay(ctx, t); done {
		return result, status
	}
	// The base that follows is compiled with the overrides still active now.
	a, settled, err := c.prepare(ctx, now)
	if !settled {
		return c.unavailableOutcome(t.ID, t.Actor)
	}
	if err != nil {
		return c.storeFailure(t.ID, err)
	}
	if a.Mode != store.ModeNormal {
		return c.reject(ctx, t, reasonInvalidState, "", now)
	}
	// Revision 0 means "no provisional base", so a request naming it can never
	// match one; without this, 0 equals the absent base and starts a rollback.
	if provisional <= 0 || a.Provisional != provisional {
		earlier, found, err := c.store.Activation(ctx, store.ByRevision, provisional)
		switch {
		case err != nil:
			return c.storeFailure(t.ID, err)
		case found:
			result, status := c.reject(ctx, t, reasonAlreadyResolved, "", now)
			result.Disposition = earlier.Disposition
			return result, status
		case a.Provisional == 0:
			return c.reject(ctx, t, reasonNoProvisional, "", now)
		default:
			return c.reject(ctx, t, reasonProvisionalMismatch, "", now)
		}
	}
	t.Candidate = a.Candidate
	if a.Confirmed != t.Expected.Int64 {
		return c.reject(ctx, t, reasonPrecondition, "", now)
	}
	if !now.Before(a.Deadline) {
		result, status := c.reject(ctx, t, reasonDeadlinePassed, "", now)
		c.endDue(ctx, a, now, withProvisional)
		return result, status
	}
	return c.endProvisional(ctx, t, a, now)
}
