// Policy generation publication and change requests.

package controller

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/module"
)

// markPublished stores the publication receipt of a change already in force.
// It outlives the request's cancellation and deadline, as the audit receipt
// does: once the swap happened, a missing receipt would misreport the change.
func (c *Controller) markPublished(ctx context.Context, id string, now time.Time) {
	if err := c.store.MarkPublished(context.WithoutCancel(ctx), id, "publisher", now); err != nil {
		c.logger.Error("recording publication receipt", "transition", id, "error", err)
	}
}

// serve publishes state and g as the one snapshot readers load.
func (c *Controller) serve(state string, g *compile.Generation) {
	c.served.Store(&served{state: state, generation: g})
}

func (c *Controller) publishGeneration(g *compile.Generation) {
	c.observations.SetPermitted(g)
	c.serve(store.ModeNormal, g)
	c.changes.Add(1)
}

// Changes identifies policy and block publications across restarts for equality checks.
func (c *Controller) Changes() string {
	return fmt.Sprintf("%s-%d", c.start, c.changes.Load())
}

// publishAuthority compiles committed authority, the active base with its
// active overrides, swaps it in and returns it; nil when it does not compile.
func (c *Controller) publishAuthority(a store.Authority) *compile.Generation {
	g, err := authorityGenerationWith(c.Network(), a, a.Overrides, c.config.Limits, c.config.Modules)
	if err != nil {
		c.unavailable(statePolicy, fmt.Sprintf("stored revision %d with overrides %v: %v", a.Revision, overrideIDs(a.Overrides), err))
		return nil
	}
	c.publishGeneration(g)
	c.scheduleDeadline(g)
	c.warn(g)
	return g
}

// warn logs the compiler's warnings for a newly published base, so the start
// log and each activation name them.
func (c *Controller) warn(g *compile.Generation) {
	for _, warning := range g.Warnings() {
		c.logger.Warn("policy warning", "revision", g.Revision(), "warning", warning)
	}
}

// authorityGenerationWith compiles the active base of a with the given overrides,
// keeping a provisional base's deadline, within limits and modules.
func authorityGenerationWith(network compile.Network, a store.Authority, overrides []store.Override, limits policy.Limits, modules *module.Registry) (*compile.Generation, error) {
	p, err := policy.DecodePolicyWith(a.Document, limits, modules)
	if err != nil {
		return nil, err
	}
	var deadline time.Time
	if a.Provisional != 0 {
		deadline = a.Deadline
	}
	return effectiveGeneration(network, p, a.Revision, deadline, overrides, limits, modules)
}

func overrideIDs(overrides []store.Override) []int64 {
	ids := make([]int64, 0, len(overrides))
	for _, o := range overrides {
		ids = append(ids, o.ID)
	}
	return ids
}

// StoredPolicy returns the stored revision id decoded within limits and
// modules (nil: the default set); a missing revision is an error.
func StoredPolicy(ctx context.Context, reads store.Reads, id int64, limits policy.Limits, modules *module.Registry) (policy.Policy, error) {
	revision, found, err := reads.Revision(ctx, id)
	if err == nil && !found {
		err = fmt.Errorf("revision %d missing", id)
	}
	if err != nil {
		return policy.Policy{}, err
	}
	return policy.DecodePolicyWith(revision.Document, limits, modules)
}

// compileEffective compiles a stored revision with the given overrides.
func (c *Controller) compileEffective(ctx context.Context, revision int64, deadline time.Time, overrides []store.Override) (*compile.Generation, error) {
	p, err := StoredPolicy(ctx, c.store, revision, c.config.Limits, c.config.Modules)
	if err != nil {
		return nil, err
	}
	return effectiveGeneration(c.Network(), p, revision, deadline, overrides, c.config.Limits, c.config.Modules)
}

// publish applies a complete proposed policy: compile it with the
// active overrides, record the audit intent, commit it as the new active base,
// swap the generation in, and record the publication receipt and the durable
// outcome event. Callers have checked that the policy changes no target the
// overrides depend on.
func (c *Controller) publish(ctx context.Context, t store.TransitionRecord, policy policy.Policy, change store.RevisionChange, overrides []store.Override, now time.Time) (Outcome, int) {
	// Compiled before anything is recorded, so a policy that cannot be served
	// is never committed; the commit then only names its revision.
	unlabelled, err := effectiveGeneration(c.Network(), policy, 0, change.Deadline, overrides, c.config.Limits, c.config.Modules)
	if err != nil {
		code, field := policyRejection(err)
		return c.reject(ctx, t, code, field, now)
	}
	if err := c.commitAudit(ctx, audit.Event{Kind: audit.TransitionIntent, Transition: t.ID, Actor: t.Actor}); err != nil {
		return auditUnavailable(t.ID)
	}
	fault.CrashPoint(fault.BeforeCommit)

	document, err := json.Marshal(policy)
	if err != nil {
		return c.commitFailure(ctx, t.ID, fmt.Errorf("encoding policy: %w", err))
	}
	change.Document = document
	change.Keep = c.config.HistoryKeep
	revision, err := c.store.CommitRevision(ctx, t, change, now)
	if err != nil {
		return c.commitFailure(ctx, t.ID, err)
	}
	fault.CrashPoint(fault.AfterCommit)

	g := unlabelled.Relabel(revision, unlabelled.Overrides())
	c.publishGeneration(g)
	c.scheduleDeadline(g)
	c.warn(g)
	fault.CrashPoint(fault.AfterSwap)

	c.markPublished(ctx, t.ID, now)
	fault.CrashPoint(fault.AfterReceipt)

	t.Revision, t.Candidate = revision, change.Candidate
	var activation *store.ActivationRecord
	event := audit.Event{Kind: outcomeKind(t), Transition: t.ID, Actor: t.Actor, Revision: revision, Generation: g.ID(), Candidate: change.Candidate}
	if !change.Deadline.IsZero() {
		activation = &store.ActivationRecord{Revision: revision, RollbackTarget: change.Parent, Deadline: change.Deadline.UTC()}
		event.Provisional, event.RollbackTarget, event.Deadline = revision, change.Parent, change.Deadline.UTC()
	}
	c.generations.record(t.ID, g.ID())
	result := committedReceipt(t, activation, nil, g.ID())
	return c.finish(ctx, result, event)
}

// finish durably records a committed mutation's outcome event and
// returns the receipt. If the audit log cannot acknowledge it, the mutation
// stays committed and is reported as such, with the outcome event pending.
func (c *Controller) finish(ctx context.Context, result Outcome, event audit.Event) (Outcome, int) {
	fault.CancelPoint(ctx, "cancel-before-outcome")
	if err := c.commitAudit(ctx, event); err != nil {
		c.logger.Error("outcome event not recorded", "transition", result.Transition, "error", err)
		c.unavailable(StateReconcile, fmt.Sprintf("outcome event for %s not recorded: %v", result.Transition, err))
		result.Reason = reasonOutcomePending
		return result, http.StatusServiceUnavailable
	}
	if err := c.store.MarkAudited(context.WithoutCancel(ctx), result.Transition, c.clock.Now()); err != nil {
		c.logger.Error("recording audit receipt", "error", err)
	}
	fault.CrashPoint(fault.AfterOutcome)
	return result, http.StatusOK
}

// Change is one whole-policy publication, used by the test publication hook.
// The transition ID makes retries safe: a repeated ID returns the recorded
// outcome instead of applying again.
type Change struct {
	ID       string          `json:"transition_id"`
	Expected int64           `json:"expected_revision"`
	Policy   json.RawMessage `json:"policy"`
}

// Publish applies a complete policy as the new confirmed base. Production
// binaries expose no route to it: whole-policy activation belongs to the
// confirmed-activation lifecycle, and only the test publication hook calls it.
// It cannot create a provisional base.
func (c *Controller) Publish(ctx context.Context, actor string, change Change) (Outcome, int) {
	validID := change.ID != "" &&
		len(change.ID) <= maxTransitionID &&
		!strings.Contains(change.ID, ":")
	if !validID {
		return Outcome{Transition: change.ID, Outcome: store.OutcomeRejected, Reason: policy.CodeSchemaInvalid}, http.StatusBadRequest
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock.Now()
	if c.store == nil || c.mode() != store.ModeNormal {
		return c.unavailableOutcome(change.ID, actor)
	}
	t := store.TransitionRecord{
		ID:       change.ID,
		Kind:     store.KindPublish,
		Actor:    actor,
		Target:   "policy",
		Expected: sql.NullInt64{Int64: change.Expected, Valid: true},
		Digest:   changeDigest(change),
	}
	if result, status, done := c.replay(ctx, t); done {
		return result, status
	}
	a, settled := c.settle(ctx, now, overridesOnly)
	if !settled {
		return c.unavailableOutcome(t.ID, t.Actor)
	}
	if a.Revision != change.Expected {
		return c.reject(ctx, t, reasonStale, "", now)
	}
	if a.Provisional != 0 {
		return c.reject(ctx, t, reasonProvisionalActive, "", now)
	}
	policy, err := policy.DecodePolicyWith(change.Policy, c.config.Limits, c.config.Modules)
	if err != nil {
		code, field := policyRejection(err)
		return c.reject(ctx, t, code, field, now)
	}
	if result, status, conflict := c.rejectConflict(ctx, t, a, policy, now); conflict {
		return result, status
	}
	return c.publish(ctx, t, policy, store.RevisionChange{Parent: a.Revision, Origin: store.KindPublish, Actor: actor, Mode: store.ModeNormal}, a.Overrides, now)
}

// rejectConflict refuses, with the active override it conflicts with, a whole
// policy that would replace the active base of a while changing or
// invalidating an active override. It reports whether it refused.
func (c *Controller) rejectConflict(ctx context.Context, t store.TransitionRecord, a store.Authority, next policy.Policy, now time.Time) (Outcome, int, bool) {
	current, err := policy.DecodePolicyWith(a.Document, c.config.Limits, c.config.Modules)
	if err != nil {
		result, status := c.storeFailure(t.ID, err)
		return result, status, true
	}
	o, err := overrideConflict(current, next, a.Overrides)
	if err != nil {
		code, field := policyRejection(err)
		result, status := c.reject(ctx, t, code, field, now)
		return result, status, true
	}
	if o == nil {
		return Outcome{}, 0, false
	}
	t.Override = o.ID
	result, status := c.reject(ctx, t, reasonOverrideConflict, "", now)
	result.Target = o.Target
	return result, status, true
}

func changeDigest(change Change) string {
	sum := sha256.New()
	fmt.Fprintf(sum, "%d|", change.Expected)
	sum.Write(change.Policy)
	return hex.EncodeToString(sum.Sum(nil))
}
