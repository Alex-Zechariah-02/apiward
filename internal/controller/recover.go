// Recovery from a transient control-plane failure: while protected admission
// is unavailable for a reason a later attempt can clear (the database or the
// audit log failed for a moment, the clock stepped back), the controller
// reads its authority again with a growing pause, and publishes it once the
// read succeeds. Until then every protected request stays refused.

package controller

import "time"

// The pause before the first retry, and the longest pause: a failure that
// lasts is retried once a minute, which costs one authority read.
const (
	firstRetry = time.Second
	lastRetry  = time.Minute
)

// outage is a state in which the controller serves no policy because
// something failed; docs/logs.md lists the codes.
type outage string

const (
	stateStore outage = "store_unavailable"
	// StateReconcile is the outage in which the audit log refused a record
	// the controller needs.
	StateReconcile  outage = "audit_reconcile_failed"
	stateClock      outage = "clock_regression"
	stateRollback   outage = "rollback_target_invalid"
	stateDeadline   outage = "deadline_mismatch"
	stateIncomplete outage = "transition_incomplete"
	statePolicy     outage = "policy_invalid"
)

// retryable reports whether a later read can clear state. An invalid stored
// policy, a rollback target or deadline that does not match, an incomplete
// transition and a stored mode that serves no policy need an administrator
// or an operator.
func retryable(state outage) bool {
	switch state {
	case stateStore, StateReconcile, stateClock:
		return true
	case stateRollback, stateDeadline, stateIncomplete, statePolicy:
		return false
	}
	return false
}

// scheduleRetry arms one retry for state, with mu held. A stop, a database
// that never opened, or a state no retry clears schedules nothing.
func (c *Controller) scheduleRetry(state outage) {
	if c.stopped() || c.store == nil || !retryable(state) || c.retry != nil {
		return
	}
	c.retryWait = min(max(2*c.retryWait, firstRetry), lastRetry)
	c.retry = time.AfterFunc(c.retryWait, func() { c.task(c.retryAuthority) })
}

// retryAuthority reads the blocked lists and the authority again. A success
// publishes a generation and resets the pause; a failure calls unavailable,
// which schedules the next retry. While the audit log that refused a record
// still fails, nothing is read or recorded and the pause stays at its shortest,
// so protected admission returns soon after the log.
func (c *Controller) retryAuthority() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.retry = nil
	if c.stopped() || !retryable(outage(c.mode())) {
		return
	}
	if outage(c.mode()) == StateReconcile && c.audit.Failed() {
		c.retryWait = 0
		c.scheduleRetry(StateReconcile)
		return
	}
	c.logger.Info("retrying the stored authority", "after", c.mode())
	ctx := c.deadline.life
	blocked, err := c.store.BlockedAccounts(ctx)
	if err != nil {
		c.unavailable(stateStore, "reading blocked accounts: "+err.Error())
		return
	}
	addresses, err := c.store.BlockedAddresses(ctx)
	if err != nil {
		c.unavailable(stateStore, "reading blocked addresses: "+err.Error())
		return
	}
	c.blocked.Store(&blocked)
	c.publishAddresses(addresses)
	c.reconcile(c.clock.Now())
	if !retryable(outage(c.mode())) {
		c.retryWait = 0
	}
}

// stopRetry cancels a pending retry, with mu held.
func (c *Controller) stopRetry() {
	if c.retry != nil {
		c.retry.Stop()
		c.retry = nil
	}
}
