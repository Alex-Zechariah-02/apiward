// Administrator enrolment and password changes.

package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/internal/session"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// sessionEnded records a session that the gateway ended. It never waits: a
// password change holds the controller lock here.
func (c *Controller) sessionEnded(e session.Ended) {
	c.audit.Record(audit.Event{Kind: "admin.session_ended", Actor: e.Admin, Session: e.Reference, Reason: string(e.Reason)})
}

// Enrol consumes an enrolment and stores the administrator's new credential.
// The password hash is computed by the caller, outside the controller lock.
// Every existing session of the administrator ends.
func (c *Controller) Enrol(ctx context.Context, e store.Enrolment, passwordHash string) (Outcome, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock.Now()
	// 32 hex characters (128 bits) of the secret's hash name the enrolment
	// uniquely and fit the transition ID cap; a stored hash is 64, so a
	// shorter one is a damaged row, refused rather than sliced.
	if len(e.Secret) < 32 {
		return c.countFailure(store.IDEnrol.ID("invalid"), fmt.Errorf("stored enrolment of %s has a %d-character secret hash", e.Name, len(e.Secret)))
	}
	t := store.TransitionRecord{ID: store.IDEnrol.ID(e.Secret[:32]), Kind: store.KindEnrol, Actor: e.Name, Target: e.Name, Digest: e.Secret}
	if !c.ready() {
		return c.unavailableOutcome(t.ID, t.Actor)
	}
	if err := c.commitAudit(ctx, audit.Event{Kind: audit.TransitionIntent, Transition: t.ID, Actor: e.Name}); err != nil {
		return auditUnavailable(t.ID)
	}
	fault.CrashPoint("enrol-" + fault.BeforeCommit)
	err := c.store.CommitEnrolment(ctx, t, e, passwordHash, now)
	if errors.Is(err, store.ErrNotUpdated) {
		// Another request consumed the secret first.
		c.audit.Record(audit.Event{Kind: audit.TransitionRejected, Transition: t.ID, Actor: e.Name, Reason: reasonEnrolmentConsumed})
		return Outcome{Transition: t.ID, Outcome: store.OutcomeRejected, Reason: reasonEnrolmentConsumed}, http.StatusUnauthorized
	}
	if err != nil {
		return c.commitFailure(ctx, t.ID, err)
	}
	c.sessions.RevokeAdmin(e.Name, time.Now())
	fault.CrashPoint("enrol-" + fault.AfterCommit)
	return c.finish(ctx, committedReceipt(t, nil, nil, ""), audit.Event{Kind: audit.TransitionCommitted, Transition: t.ID, Actor: e.Name})
}

// ChangePassword replaces an administrator's password, provided the
// credential is still the one the caller verified, and ends every session of
// that administrator.
func (c *Controller) ChangePassword(ctx context.Context, admin store.Administrator, passwordHash string) (Outcome, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock.Now()
	t := store.TransitionRecord{
		ID:     store.IDPassword.ID(admin.Name, admin.Credential),
		Kind:   store.KindPassword,
		Actor:  admin.Name,
		Target: admin.Name,
		Digest: "password",
	}
	if !c.ready() {
		return c.unavailableOutcome(t.ID, t.Actor)
	}
	if err := c.commitAudit(ctx, audit.Event{Kind: audit.TransitionIntent, Transition: t.ID, Actor: admin.Name}); err != nil {
		return auditUnavailable(t.ID)
	}
	err := c.store.CommitPassword(ctx, t, admin.Name, admin.Credential, passwordHash, now)
	if errors.Is(err, store.ErrNotUpdated) {
		c.audit.Record(audit.Event{Kind: audit.TransitionRejected, Transition: t.ID, Actor: admin.Name, Reason: reasonChanged})
		return Outcome{Transition: t.ID, Outcome: store.OutcomeRejected, Reason: reasonChanged}, http.StatusConflict
	}
	if err != nil {
		return c.commitFailure(ctx, t.ID, err)
	}
	c.sessions.RevokeAdmin(admin.Name, time.Now())
	return c.finish(ctx, committedReceipt(t, nil, nil, ""), audit.Event{Kind: audit.TransitionCommitted, Transition: t.ID, Actor: admin.Name})
}
