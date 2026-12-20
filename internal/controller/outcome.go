// Change outcomes, rejections and their audit records.

package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// Rejection reasons written in more than one place. The strings are the
// Admin API's reason codes; each name is reason plus the code's own words.
const (
	reasonPrecondition         = "PRECONDITION_FAILED"
	reasonNotFound             = "NOT_FOUND"
	reasonInvalidState         = "INVALID_STATE"
	reasonTargetInvalid        = "TARGET_INVALID"
	reasonStoreError           = "STORE_ERROR"
	reasonProvisionalActive    = "PROVISIONAL_ACTIVE"
	reasonOverrideConflict     = "OVERRIDE_CONFLICT"
	reasonCandidateUnavailable = "CANDIDATE_UNAVAILABLE"
	reasonAlreadyResolved      = "ALREADY_RESOLVED"
	reasonUnavailable          = "UNAVAILABLE"
	reasonAuditUnavailable     = "AUDIT_UNAVAILABLE"
	reasonIDReused             = "TRANSITION_ID_REUSED"
	reasonStale                = "STALE"
	reasonProvisionalMismatch  = "PROVISIONAL_MISMATCH"
	reasonOverrideLimit        = "OVERRIDE_LIMIT"
	reasonOutcomePending       = "OUTCOME_AUDIT_PENDING"
	reasonNoProvisional        = "NO_PROVISIONAL"
	reasonLimitExceeded        = "LIMIT_EXCEEDED"
	reasonKeysInvalid          = "KEYS_INVALID"
	reasonEnrolmentConsumed    = "ENROLMENT_CONSUMED"
	reasonDeadlinePassed       = "DEADLINE_PASSED"
	reasonChanged              = "CREDENTIAL_CHANGED"
	reasonCandidateStale       = "CANDIDATE_STALE"
	reasonCandidateIntegrity   = "CANDIDATE_INTEGRITY"
)

// UnstoredReasons returns the rejection reasons the controller answers without
// storing a disposition under the transition ID.
func UnstoredReasons() []string {
	return []string{reasonStoreError, reasonUnavailable, reasonAuditUnavailable}
}

// overrideRejected is the audit kind of a refused temporary override change.
const overrideRejected = "tpo.rejected"

// outcomeKind names the outcome event of a committed transition.
func outcomeKind(t store.TransitionRecord) string {
	switch t.Kind {
	case store.KindAccountBlock, store.KindAccountUnblock, store.KindAddressBlock, store.KindAddressUnblock, store.KindReload, store.KindClockReset:
		return t.Kind
	case store.KindActivate:
		return "cpa.activated"
	case store.KindConfirm:
		return "cpa.confirmed"
	case store.KindRollback:
		return "cpa.rolled_back"
	case store.KindTimeout:
		return "cpa.timed_out"
	case store.KindCreate:
		return "tpo.created"
	case store.KindRevoke:
		return "tpo.revoked"
	case store.KindExpire:
		return "tpo.expired"
	}
	if t.Revision != 0 {
		return "transition.published"
	}
	return audit.TransitionCommitted
}

// commitAudit waits for e to be durable within the audit wait. The wait does
// not end with the request's own deadline: a record of a change already made
// must not be lost because the request ran long.
func (c *Controller) commitAudit(ctx context.Context, e audit.Event) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.config.AuditTimeout)
	defer cancel()
	return c.audit.Commit(ctx, e)
}

// Outcome is the controller receipt for a mutation. For a provisional base,
// Revision is the active base after the transition, Provisional the revision
// the lifecycle concerns and RollbackTarget the confirmed revision it returns
// to.
type Outcome struct {
	Transition     string    `json:"transition_id"`
	Outcome        string    `json:"outcome"`
	Reason         string    `json:"reason,omitempty"`
	Field          string    `json:"field,omitempty"`
	Revision       int64     `json:"revision,omitempty"`
	Generation     string    `json:"generation,omitempty"`
	Candidate      int64     `json:"candidate,omitempty"`
	Provisional    int64     `json:"provisional,omitempty"`
	RollbackTarget int64     `json:"rollback_target,omitempty"`
	Deadline       time.Time `json:"deadline,omitzero"`
	Disposition    string    `json:"disposition,omitempty"`
	// For a temporary override: its identifier, the control and target it
	// governs and its expiry time. Override also names the active override a
	// refused candidate conflicts with.
	Override int64     `json:"override,omitempty"`
	Target   string    `json:"target,omitempty"`
	Expires  time.Time `json:"expires_at,omitzero"`
}

// unavailableOutcome refuses a mutation the controller cannot process now (no
// database, or a stop has begun) and records the refusal with the
// administrator who asked; once the security log has closed, the record is
// counted as lost.
func (c *Controller) unavailableOutcome(id, actor string) (Outcome, int) {
	// A mutation called before Open has no security log to record in.
	if c.audit != nil {
		c.audit.Record(audit.Event{Kind: audit.TransitionRejected, Transition: id, Actor: actor, Reason: reasonUnavailable})
	}
	return Outcome{Transition: id, Outcome: store.OutcomeRejected, Reason: reasonUnavailable}, http.StatusServiceUnavailable
}

// auditUnavailable refuses a mutation whose intent event could not be
// recorded; nothing was committed.
func auditUnavailable(id string) (Outcome, int) {
	return Outcome{Transition: id, Outcome: store.OutcomeRejected, Reason: reasonAuditUnavailable}, http.StatusServiceUnavailable
}

// reject refuses a mutation and records the refusal under its identity, so a
// retry returns the same answer. The server-chosen kinds (genesis, recovery,
// enrolment, automatic rollback and expiry) are not recorded: one refused
// attempt must not block the transition they name.
func (c *Controller) reject(ctx context.Context, t store.TransitionRecord, reason, field string, now time.Time) (Outcome, int) {
	t.Reason, t.Field = reason, field
	result := Outcome{Transition: t.ID, Outcome: store.OutcomeRejected, Reason: reason, Field: field, Override: t.Override}
	event := rejectionEvent(t)
	if serverKind(t.Kind) {
		c.audit.Record(event)
		return result, rejectionStatus(reason)
	}
	if err := c.store.RecordRejection(ctx, t, now); err != nil {
		return c.storeFailure(t.ID, err)
	}
	if err := c.commitAudit(ctx, event); err != nil {
		c.logger.Error("rejection event not recorded", "transition", t.ID, "error", err)
		c.unavailable(StateReconcile, fmt.Sprintf("rejection event for %s not recorded: %v", t.ID, err))
		result.Reason = reasonOutcomePending
		return result, http.StatusServiceUnavailable
	}
	if err := c.store.MarkAudited(context.WithoutCancel(ctx), t.ID, c.clock.Now()); err != nil {
		c.logger.Error("recording audit receipt", "error", err)
	}
	return result, rejectionStatus(reason)
}

func rejectionEvent(t store.TransitionRecord) audit.Event {
	return audit.Event{Kind: rejectionKind(t.Kind), Transition: t.ID, Actor: t.Actor, Target: t.Target,
		Reason: t.Reason, Candidate: t.Candidate, Override: t.Override}
}

func rejectionKind(kind string) string {
	family, known := store.KindFamily(kind)
	switch {
	case known && family == store.FamilyActivation:
		return "cpa.rejected"
	case known && family == store.FamilyOverride:
		return overrideRejected
	default:
		return audit.TransitionRejected
	}
}

func serverKind(kind string) bool {
	switch kind {
	case store.KindGenesis, store.KindRecovery, store.KindTimeout, store.KindExpire, store.KindEnrol:
		return true
	default:
		return false
	}
}

func rejectionStatus(reason string) int {
	switch reason {
	case reasonStale, reasonProvisionalActive, reasonInvalidState, reasonCandidateUnavailable, reasonCandidateStale,
		reasonCandidateIntegrity, reasonNoProvisional, reasonProvisionalMismatch, reasonAlreadyResolved, reasonDeadlinePassed,
		reasonOverrideConflict, reasonOverrideLimit:
		return http.StatusConflict
	case reasonPrecondition:
		return http.StatusPreconditionFailed
	case reasonNotFound:
		return http.StatusNotFound
	case reasonIDReused:
		return http.StatusUnprocessableEntity
	case reasonKeysInvalid:
		return http.StatusUnprocessableEntity
	case reasonTargetInvalid:
		return http.StatusInternalServerError
	default:
		return http.StatusBadRequest
	}
}

func policyRejection(err error) (string, string) {
	if policyErr, ok := errors.AsType[*policy.PolicyError](err); ok {
		return policyErr.Code, policyErr.Field
	}
	return policy.CodeSchemaInvalid, ""
}

// storeFailure ends a change the database could not complete: the change's
// identity gets a transition.failed record and the failure is counted, so it is
// visible beyond the log line.
func (c *Controller) storeFailure(id string, err error) (Outcome, int) {
	c.audit.Record(audit.Event{Kind: audit.TransitionFailed, Transition: id, Reason: reasonStoreError})
	return c.countFailure(id, err)
}

// commitFailure ends a change whose commit failed after its intent event was
// acknowledged. Its transition.failed event is acknowledged too, so the
// security log never holds that intent without an outcome while it accepts
// records.
func (c *Controller) commitFailure(ctx context.Context, id string, err error) (Outcome, int) {
	if auditErr := c.commitAudit(ctx, audit.Event{Kind: audit.TransitionFailed, Transition: id, Reason: reasonStoreError}); auditErr != nil {
		c.logger.Error("failure event not recorded", "transition", id, "error", auditErr)
	}
	return c.countFailure(id, err)
}

// countFailure logs and counts a database failure and returns its refusal.
func (c *Controller) countFailure(id string, err error) (Outcome, int) {
	c.logger.Error("control-plane database failure", "error", err)
	c.failures.Add(1)
	return Outcome{Transition: id, Outcome: store.OutcomeRejected, Reason: reasonStoreError}, http.StatusServiceUnavailable
}
