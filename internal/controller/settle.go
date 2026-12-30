// Settlement of the overrides and the provisional deadline due at one check:
// the due set is computed once, then one compile, one audit intent per
// ending, one store transaction, one publish and one outcome per ending.

package controller

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// settlement names what a check may end: overrides alone, or also a
// provisional base past its deadline.
type settlement int

const (
	overridesOnly settlement = iota
	withProvisional
)

// expiry is one override whose expiry time has passed and the transition
// that ends it.
type expiry struct {
	override store.Override
	record   store.TransitionRecord
}

// due is the set of endings due together at one check.
type due struct {
	ended   []expiry                // in expiry order
	timeout *store.TransitionRecord // the provisional base's timeout; nil if none
	next    []store.Override        // overrides still active after the endings
}

// settle ends, together, every override whose expiry time has passed at now
// and, when scope is withProvisional, a provisional base whose deadline has
// passed. Mutation requests settle overrides only, so a request about a
// provisional base past its deadline is still answered as such. settle
// returns the stored authority once nothing more is due, and false when the
// endings could not be completed or the store could not be read; protected
// admission has then stopped.
func (c *Controller) settle(ctx context.Context, now time.Time, scope settlement) (store.Authority, bool) {
	a, err := c.store.Load(ctx)
	if err != nil {
		c.unavailable(stateStore, err.Error())
		return store.Authority{}, false
	}
	a, _, settled := c.endDue(ctx, a, now, scope)
	return a, settled
}

func dueAt(a store.Authority, now time.Time, scope settlement) due {
	d := due{next: make([]store.Override, 0, len(a.Overrides))}
	for _, o := range a.Overrides {
		if now.Before(o.ExpiresAt) {
			d.next = append(d.next, o)
			continue
		}
		t := store.TransitionRecord{
			ID:       store.IDExpiry.ID(o.ID),
			Kind:     store.KindExpire,
			Actor:    "controller",
			Target:   fmt.Sprintf("override %d", o.ID),
			Override: o.ID,
		}
		t.Digest = t.ID
		d.ended = append(d.ended, expiry{override: o, record: t})
	}
	slices.SortStableFunc(d.ended, func(x, y expiry) int { return x.override.ExpiresAt.Compare(y.override.ExpiresAt) })
	if scope == withProvisional && a.Provisional != 0 && !now.Before(a.Deadline) {
		d.timeout = &store.TransitionRecord{
			ID:        store.IDTimeout.ID(a.Provisional),
			Kind:      store.KindTimeout,
			Actor:     "controller",
			Target:    store.Target(store.TargetRevision, a.Provisional),
			Candidate: a.Candidate,
			Revision:  a.Confirmed,
		}
		d.timeout.Expected.Int64, d.timeout.Expected.Valid = a.Confirmed, true
		d.timeout.Digest = d.timeout.ID
	}
	return d
}

// expiries lists the ended overrides' transitions, in expiry order.
func (d due) expiries() []store.TransitionRecord {
	records := make([]store.TransitionRecord, 0, len(d.ended)+1)
	for _, e := range d.ended {
		records = append(records, e.record)
	}
	return records
}

// records lists every ending's transition: the expiries, then the timeout.
func (d due) records() []store.TransitionRecord {
	if d.timeout == nil {
		return d.expiries()
	}
	return append(d.expiries(), *d.timeout)
}

// endDue ends the endings of a due at now under their deterministic
// identities, so a repeated attempt can never apply twice. Every intent is
// recorded before the one store commit, the generation that follows is
// published once, and every outcome names it. While no policy is served, that
// generation is returned for the reconciliation to publish instead. Anything
// that cannot be completed stops protected admission rather than keep serving
// an override or provisional base that is being withdrawn. It returns the
// stored authority, the generation (nil when nothing was due) and whether
// every ending was completed.
func (c *Controller) endDue(ctx context.Context, a store.Authority, now time.Time, scope settlement) (store.Authority, *compile.Generation, bool) {
	d := dueAt(a, now, scope)
	records := d.records()
	if len(records) == 0 {
		return a, nil, true
	}
	ids := make([]string, 0, len(records))
	for _, t := range records {
		ids = append(ids, t.ID)
	}
	failed := func(reason string) (store.Authority, *compile.Generation, bool) {
		c.unavailable(stateIncomplete, fmt.Sprintf("%s not completed: %s", strings.Join(ids, ", "), reason))
		return store.Authority{}, nil, false
	}
	stage := "tpo-expire"
	if d.timeout != nil {
		stage = fault.Timeout
	}

	g, err := c.compileDue(ctx, a, d)
	if err != nil {
		c.logger.Error("compiling the policy that follows the due endings", "transitions", ids, "error", err)
		for _, t := range records {
			c.reject(ctx, t, reasonTargetInvalid, "", now)
		}
		return failed("effective policy invalid")
	}
	if err := c.settleIntents(ctx, records); err != nil {
		c.unavailable(StateReconcile, fmt.Sprintf("%s not completed: audit unavailable: %v", strings.Join(ids, ", "), err))
		return store.Authority{}, nil, false
	}
	fault.CrashPoint(stage + "-" + fault.BeforeCommit)
	if err := c.store.CommitExpiries(ctx, a, d.expiries(), d.timeout, now); err != nil {
		for _, id := range ids {
			if auditErr := c.commitAudit(ctx, audit.Event{Kind: audit.TransitionFailed, Transition: id, Reason: reasonStoreError}); auditErr != nil {
				c.logger.Error("failure event not recorded", "transition", id, "error", auditErr)
			}
		}
		c.countFailure(ids[0], err)
		return failed("commit failed")
	}
	fault.CrashPoint(stage + "-" + fault.AfterCommit)

	if c.generation() != nil {
		c.publishGeneration(g)
		c.scheduleDeadline(g)
		if d.timeout != nil {
			c.warn(g)
		}
		fault.CrashPoint(stage + "-" + fault.AfterSwap)
		for _, id := range ids {
			c.markPublished(ctx, id, now)
		}
		fault.CrashPoint(stage + "-" + fault.AfterReceipt)
	}
	if !c.finishDue(ctx, a, d, g) {
		return store.Authority{}, nil, false
	}

	if d.timeout == nil {
		a.Overrides = d.next
		return a, g, true
	}
	// The rollback changed the base and its activation record, which the
	// callers read from the stored authority.
	a, err = c.store.Load(ctx)
	if err != nil {
		c.unavailable(stateStore, err.Error())
		return store.Authority{}, nil, false
	}
	return a, g, true
}

func (c *Controller) settleIntents(ctx context.Context, records []store.TransitionRecord) error {
	var recorded map[string]audit.Trace
	// Before authority is restored, the previous attempt may have logged
	// some intents and stopped without committing the endings.
	if c.generation() == nil {
		wanted := make(map[string]audit.TransitionMatch, len(records))
		for _, t := range records {
			wanted[t.ID] = audit.TransitionMatch{Kind: audit.TransitionIntent, After: c.pending[t.ID]}
		}
		mark := c.audit.Mark()
		var err error
		recorded, err = c.audit.FindTransitions(ctx, wanted)
		if err != nil {
			return err
		}
		for id, trace := range recorded {
			if trace == audit.TraceAbsent {
				c.pending[id] = mark
			}
		}
	}
	for _, t := range records {
		// An intent that a file away may hold is recorded again: an ending never waits for the archive.
		if recorded[t.ID] == audit.TraceFound {
			continue
		}
		if err := c.commitAudit(ctx, audit.Event{Kind: audit.TransitionIntent, Transition: t.ID, Actor: t.Actor, Override: t.Override}); err != nil {
			return err
		}
	}
	return nil
}

// compileDue compiles the generation that follows the endings of d: the
// rollback target when the provisional base times out, otherwise the active
// base of a, each with the overrides still active.
func (c *Controller) compileDue(ctx context.Context, a store.Authority, d due) (*compile.Generation, error) {
	if d.timeout == nil {
		return authorityGenerationWith(c.Network(), a, d.next, c.config.Limits, c.config.Modules)
	}
	g, err := c.compileEffective(ctx, a.Confirmed, time.Time{}, d.next)
	if err == nil {
		err = fault.RollbackFault()
	}
	return g, err
}

// finishDue durably records each ending's outcome event, each naming the one
// generation g that follows them all, and reports whether every one was
// recorded. A provisional base that stays pending is named in the override
// outcomes.
func (c *Controller) finishDue(ctx context.Context, a store.Authority, d due, g *compile.Generation) bool {
	recorded := true
	for _, e := range d.ended {
		o, t := e.override, e.record
		t.Revision = g.Revision()
		o.Status, o.Resolution = store.OverrideExpired, t.ID
		c.generations.record(t.ID, g.ID())
		result := committedReceipt(t, nil, &o, g.ID())
		event := audit.Event{Kind: outcomeKind(t), Transition: t.ID, Actor: t.Actor, Revision: g.Revision(), Generation: g.ID(),
			Override: o.ID, Target: o.Target, Expires: o.ExpiresAt}
		if a.Provisional != 0 && d.timeout == nil {
			event.Provisional, event.RollbackTarget, event.Deadline = a.Provisional, a.Confirmed, a.Deadline.UTC()
		}
		_, status := c.finish(ctx, result, event)
		recorded = recorded && status == http.StatusOK
	}
	if d.timeout == nil {
		return recorded
	}
	t := *d.timeout
	t.Revision, t.Candidate = a.Confirmed, a.Candidate
	c.generations.record(t.ID, g.ID())
	activation := &store.ActivationRecord{Revision: a.Provisional, RollbackTarget: a.Confirmed, Disposition: store.Disposition(t.Kind), Resolution: t.ID}
	result := committedReceipt(t, activation, nil, g.ID())
	event := audit.Event{Kind: outcomeKind(t), Transition: t.ID, Actor: t.Actor, Revision: a.Confirmed, Generation: g.ID(),
		Candidate: a.Candidate, Provisional: a.Provisional, RollbackTarget: a.Confirmed, Deadline: a.Deadline.UTC()}
	_, status := c.finish(ctx, result, event)
	return recorded && status == http.StatusOK
}
