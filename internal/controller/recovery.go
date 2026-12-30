// Startup reconciliation of stored state, audit and unfinished outcomes.

package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// reconcile rebuilds the runtime generation from committed authority. It never
// falls back to an older revision: anything it cannot establish leaves the
// gateway serving no protected request.
func (c *Controller) reconcile(now time.Time) {
	// No deadline: nothing is served until reconciliation ends, and the work
	// is bounded by the history the database keeps. A stop ends it.
	ctx := c.deadline.life
	a, err := c.store.Load(ctx)
	if err != nil {
		c.unavailable(stateStore, err.Error())
		return
	}
	if err := c.reconcileAudit(ctx, now); err != nil {
		c.unavailable(StateReconcile, fmt.Sprintf("recording missing outcome events: %v", err))
		return
	}
	if a.Mode != store.ModeNormal {
		c.unavailable(outage(a.Mode), "")
		return
	}
	if now.Before(a.HighWater.Add(-store.ClockTolerance)) {
		c.unavailable(stateClock, "")
		return
	}
	// A provisional base or an override whose time ran out while the gateway
	// was stopped is ended before anything is served; it is never published
	// again.
	a, g, settled := c.endDue(ctx, a, now, withProvisional)
	if !settled {
		return
	}
	// A provisional base is served only while the base it returns to can
	// still be restored with the active overrides.
	if a.Provisional != 0 {
		if _, err := c.compileEffective(ctx, a.Confirmed, time.Time{}, a.Overrides); err != nil {
			c.unavailable(stateRollback, fmt.Sprintf("rollback target revision %d: %v", a.Confirmed, err))
			return
		}
	}
	if g == nil {
		if g = c.compileAuthority(a); g == nil {
			return
		}
	}
	// Protected admission opens only after this record is saved.
	if err := c.commitAudit(ctx, audit.Event{Kind: "controller.reconciled", Generation: g.ID(), Revision: g.Revision()}); err != nil {
		c.unavailable(StateReconcile, fmt.Sprintf("recording the reconciliation: %v", err))
		return
	}
	c.publishGeneration(g)
	c.scheduleDeadline(g)
	c.warn(g)
	ids, err := c.store.Unpublished(ctx)
	if err != nil {
		c.unavailable(stateStore, fmt.Sprintf("reading publication receipts: %v", err))
		return
	}
	for _, id := range ids {
		inForce, err := c.serves(ctx, g, id, now)
		if err != nil {
			c.unavailable(stateStore, fmt.Sprintf("reading the unpublished transition %s: %v", id, err))
			return
		}
		if !inForce {
			continue
		}
		if err := c.store.MarkPublished(ctx, id, "reconciliation", now); err != nil {
			c.unavailable(stateStore, fmt.Sprintf("recording publication receipt: %v", err))
			return
		}
	}
	if err := c.store.RaiseHighWater(ctx, now); err != nil {
		c.unavailable(stateStore, fmt.Sprintf("recording clock high-water mark: %v", err))
	}
}

// serves reports whether what is in force now, with g, holds the result of the
// committed transition id. A trial, temporary rule or address block that ended
// while the gateway was stopped may never have been in force, so it gets no
// publication receipt.
func (c *Controller) serves(ctx context.Context, g *compile.Generation, id string, now time.Time) (bool, error) {
	t, found, err := c.store.Transition(ctx, id)
	if err != nil || !found {
		return false, err
	}
	switch t.Kind {
	case store.KindCreate:
		o, found, err := c.store.OverrideOf(ctx, id)
		return found && slices.Contains(g.Overrides(), o.ID), err
	case store.KindRevoke, store.KindExpire:
		return true, nil // an ended rule is in no later generation
	case store.KindAddressBlock:
		list := c.Addresses()
		if list == nil {
			return false, nil
		}
		entry, found := list.Find(t.Target)
		if !found || !entry.Active(now) {
			return false, nil
		}
		// The stored answer is the entry this change left, which a later block
		// of the same range replaces.
		left, err := c.store.ControlResult(ctx, id)
		if err != nil {
			return false, err
		}
		held, err := json.Marshal(entry)
		return bytes.Equal(held, left), err
	}
	return t.Revision == 0 || t.Revision == g.Revision(), nil
}

// reconcileAudit restores missing outcome records and their receipts from
// the database's authoritative disposition. An outcome that an archived file
// may hold while the archive folder is away stays pending, so it is never
// recorded twice.
func (c *Controller) reconcileAudit(ctx context.Context, now time.Time) error {
	ids, err := c.store.Unaudited(ctx)
	if err != nil {
		return err
	}
	records := make([]store.TransitionRecord, 0, len(ids))
	wanted := make(map[string]audit.TransitionMatch, len(ids))
	for _, id := range ids {
		t, found, err := c.store.Transition(ctx, id)
		if err != nil {
			return fmt.Errorf("transition %s: %w", id, err)
		}
		if !found {
			return fmt.Errorf("transition %s is listed as unaudited but not stored", id)
		}
		match := audit.TransitionMatch{Kind: outcomeKind(t), Since: t.Committed, After: c.pending[id]}
		if t.Outcome == store.OutcomeRejected {
			match.Kind, match.Reason = rejectionKind(t.Kind), t.Reason
		}
		wanted[id] = match
		records = append(records, t)
	}
	mark := c.audit.Mark()
	found, err := c.audit.FindTransitions(ctx, wanted)
	if err != nil {
		return err
	}
	for _, t := range records {
		switch found[t.ID] {
		case audit.TraceUnknown:
			c.logger.Warn("a security log file that may hold this outcome is away, missing or damaged; the outcome stays pending until a start that reads it, or that has an archived file in a new archive folder", "transition", t.ID, "log", c.config.AuditLog)
			continue
		case audit.TraceAbsent:
			c.pending[t.ID] = mark // the search found no older record
			if err := c.backfillAudit(ctx, t); err != nil {
				return err
			}
		case audit.TraceFound:
			c.audit.Settle(t.ID)
		}
		if err := c.store.MarkAudited(ctx, t.ID, now); err != nil {
			return err
		}
		delete(c.pending, t.ID)
	}
	return nil
}

func (c *Controller) backfillAudit(ctx context.Context, t store.TransitionRecord) error {
	if t.Outcome == store.OutcomeRejected {
		return c.commitAudit(ctx, rejectionEvent(t))
	}
	event := audit.Event{Kind: outcomeKind(t), Transition: t.ID, Actor: t.Actor, Target: t.Target, Revision: t.Revision, Candidate: t.Candidate, Reason: "reconciled"}
	if family, known := store.KindFamily(t.Kind); known && family == store.FamilyOverride {
		o, found, err := c.store.OverrideOf(ctx, t.ID)
		if err != nil {
			return fmt.Errorf("override of transition %s: %w", t.ID, err)
		}
		if !found {
			return fmt.Errorf("transition %s has no stored override", t.ID)
		}
		event.Override, event.Target, event.Expires = o.ID, o.Target, o.ExpiresAt
	}
	return c.commitAudit(ctx, event)
}

// replay returns the recorded outcome when the mutation identity was already
// processed. The same identity with a different request is refused, so a
// retried request can never apply twice and a reused identity can never
// change what was recorded.
func (c *Controller) replay(ctx context.Context, t store.TransitionRecord) (Outcome, int, bool) {
	previous, found, err := c.store.Transition(ctx, t.ID)
	if err != nil {
		result, status := c.storeFailure(t.ID, err)
		return result, status, true
	}
	if !found {
		return Outcome{}, 0, false
	}
	result := Outcome{Transition: t.ID, Outcome: store.OutcomeRejected, Reason: reasonIDReused}
	if previous.Digest != t.Digest {
		return result, http.StatusUnprocessableEntity, true
	}
	if previous.Outcome == store.OutcomeRejected {
		result.Outcome, result.Reason, result.Field = previous.Outcome, previous.Reason, previous.Field
		if !previous.Audited {
			result.Reason = reasonOutcomePending
			return result, http.StatusServiceUnavailable, true
		}
		return result, rejectionStatus(previous.Reason), true
	}
	var activation *store.ActivationRecord
	if family, known := store.KindFamily(previous.Kind); known && family == store.FamilyActivation {
		// The activation record holds the rest of a lifecycle receipt.
		a, found, err := c.store.Activation(ctx, store.ByCandidate, previous.Candidate)
		if err == nil && !found {
			err = fmt.Errorf("candidate %d has no stored activation", previous.Candidate)
		}
		if err != nil {
			result, status := c.storeFailure(t.ID, fmt.Errorf("activation of candidate %d: %w", previous.Candidate, err))
			return result, status, true
		}
		activation = &a
	}
	var override *store.Override
	if family, known := store.KindFamily(previous.Kind); known && family == store.FamilyOverride {
		// The override record holds the rest of an override receipt.
		o, found, err := c.store.OverrideOf(ctx, previous.ID)
		if err == nil && !found {
			err = fmt.Errorf("transition %s has no stored override", previous.ID)
		}
		if err != nil {
			result, status := c.storeFailure(t.ID, fmt.Errorf("override of transition %s: %w", previous.ID, err))
			return result, status, true
		}
		override = &o
	}
	gen, err := c.replayGeneration(ctx, previous)
	if err != nil {
		result, status := c.storeFailure(t.ID, fmt.Errorf("reading replay generation for %s: %w", previous.ID, err))
		return result, status, true
	}
	result = committedReceipt(previous, activation, override, gen)
	if !previous.Audited {
		result.Reason = reasonOutcomePending
		return result, http.StatusServiceUnavailable, true
	}
	return result, http.StatusOK, true
}
