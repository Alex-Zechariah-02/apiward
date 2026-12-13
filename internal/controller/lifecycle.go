// Controller start, stop and admission state.

package controller

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

var (
	// ErrStopped refuses work on a controller that Stop has ended.
	ErrStopped = errors.New("controller stopped")
	// ErrStarted refuses Start after Start succeeded.
	ErrStarted = errors.New("controller already started")
)

// ShutdownWait bounds how long Stop waits for admin requests in progress; the
// native gateway waits that long for the requests of both its listeners
// together.
const ShutdownWait = 5 * time.Second

// phase is the controller's lifecycle, changed only under mu. Open moves
// prepared to opening, then to open (or back to prepared when it fails);
// Start moves open to started; BeginStop moves any earlier phase to
// stopping and shutdown moves stopping to stopped. Every other change is
// refused, so no phase is entered twice.
type phase uint8

const (
	phasePrepared phase = iota
	phaseOpening
	phaseOpen
	phaseStarted
	phaseStopping
	phaseStopped
)

// stopped reports whether the stop has begun, with mu held.
func (c *Controller) stopped() bool { return c.phase >= phaseStopping }

// beginOpen moves a prepared controller to opening.
func (c *Controller) beginOpen() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.stopped():
		return ErrStopped
	case c.phase != phasePrepared:
		return errors.New("controller already opened")
	}
	c.phase = phaseOpening
	return nil
}

// abandonOpen returns a controller whose Open failed before it held
// anything to prepared, unless a stop began meanwhile, and returns err.
func (c *Controller) abandonOpen(err error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.phase == phaseOpening {
		c.phase = phasePrepared
	}
	return err
}

// Start serves admin, the Admin API, on its loopback listener. Protected
// admission does not wait for it: it follows the generation published since
// Open. Start succeeds at most once, only after Open, and never once Stop
// has begun.
func (c *Controller) Start(admin http.Handler) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.stopped():
		return ErrStopped
	case c.phase == phaseStarted:
		return ErrStarted
	case c.phase != phaseOpen:
		return errors.New("controller not opened")
	}
	if err := c.startAdmin(admin); err != nil {
		return err
	}
	c.phase = phaseStarted
	c.startUseSaver()
	return nil
}

func (c *Controller) startUseSaver() {
	stop := make(chan struct{})
	c.permitStop = stop
	c.permitWG.Go(func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if err := c.savePermitUse(context.Background()); err != nil {
					c.logger.Error("saving permission use", "error", err)
				}
			}
		}
	})
}

// savePermitUse saves the permission use within its own ShutdownWait, which
// a stop bound already spent does not shorten.
func (c *Controller) savePermitUse(parent context.Context) error {
	c.mu.Lock()
	st := c.store
	c.mu.Unlock()
	if st == nil {
		return nil
	}
	now := c.clock.Now()
	snap := c.observations.PermitUseSnapshot(now)
	state := store.PermitUseState{Since: snap.Since, Requests: snap.Requests, Used: make([]store.PermitUseRow, 0, len(snap.Used))}
	for pair, at := range snap.Used {
		state.Used = append(state.Used, store.PermitUseRow{Role: pair[0], Operation: pair[1], LastUsed: at})
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), ShutdownWait)
	defer cancel()
	return st.ReplacePermitUse(ctx, state, now.Add(-monitor.UseWindowDays*24*time.Hour))
}

// Stop begins the stop (see BeginStop), shuts the Admin API down, waiting at
// most ShutdownWait for admin requests in progress, then closes the
// audit log, waiting at most AuditDrainWait for the events queued until then
// to be written, and the database. It returns nil only when every step
// completed. It also releases a controller that was never started. Stop may
// be called any number of times, also concurrently: the controller stops
// once, and every call returns that stop's result.
func (c *Controller) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), ShutdownWait)
	defer cancel()
	return c.StopWithin(ctx)
}

// StopWithin is Stop with ctx bounding the wait for admin requests in
// progress; the native gateway shares that bound with its data plane.
func (c *Controller) StopWithin(ctx context.Context) error {
	c.stopOnce.Do(func() { c.stopErr = c.shutdown(ctx) })
	return c.stopErr
}

// BeginStop ends protected admission and every change of authority: the
// published generation is withdrawn, so a request that has not captured one
// yet is refused; mutations and the deadline timer change nothing any more;
// Start is refused. A request that captured a generation earlier runs to its
// end with it. Stop begins with it; the native gateway calls it after its
// data plane stops accepting connections.
func (c *Controller) BeginStop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped() {
		return
	}
	c.phase = phaseStopping
	c.deadline.end()
	c.observations.Close()
	c.serve(stateStopping, nil)
	if c.deadline.timer != nil {
		c.deadline.timer.Stop()
	}
	c.stopRetry()
	if c.permitStop != nil {
		close(c.permitStop)
		c.permitStop = nil
	}
}

func (c *Controller) shutdown(ctx context.Context) error {
	c.BeginStop()
	c.mu.Lock()
	admin := c.admin
	c.mu.Unlock()
	// Admin requests in progress may need the lock to finish, so the listener
	// is shut down without holding it.
	err := stopAdmin(ctx, admin)
	c.adminWG.Wait()
	c.permitWG.Wait()
	c.expiryWG.Wait()
	saveErr := c.savePermitUse(ctx)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.phase = phaseStopped
	c.serve(stateStopped, nil)
	errs := []error{err, saveErr}
	// A controller stopped before Open finished holds no audit log; Open
	// closes what it opened when it sees the stop.
	if c.audit != nil {
		// Every producer of audit events has stopped by now: the admission
		// and admin requests of the stopped listeners, mutations (the lock is
		// held) and the deadline timer (no generation is published). What they
		// queued is written before the database closes; an event arriving
		// later anyway, from a request cut off by an incomplete listener
		// shutdown, is counted as lost.
		pending, _ := c.audit.Unconfirmed()
		c.logger.Info("draining the audit log", "pending", pending)
		// The drain has its own bound: a listener that used the whole stop
		// bound must not leave the records unconfirmed.
		drain, cancel := context.WithTimeout(context.WithoutCancel(ctx), audit.AuditDrainWait)
		defer cancel()
		errs = append(errs, c.audit.Close(drain))
	}
	if c.store != nil {
		errs = append(errs, c.store.Close())
	}
	if c.ownership != nil {
		errs = append(errs, c.ownership.Close())
	}
	return errors.Join(errs...)
}

const (
	// AdmissionReady is the state of a published, unexpired generation with a working audit log.
	AdmissionReady = "ready"
	// AdmissionUnavailable is the state of admission without usable authority.
	AdmissionUnavailable = "unavailable"
	// AdmissionExpired is the state of a published generation past its deadline.
	AdmissionExpired = "generation_expired"
	// AdmissionAuditFailed is the state of an audit log that cannot accept acknowledgements.
	AdmissionAuditFailed = "audit_failed"
)

// Admission reports whether protected admission can run at this moment:
// "ready" when a published generation is unexpired and the audit log accepts
// acknowledgements, otherwise why it cannot (the stop, the deployment mode,
// "unavailable", "generation_expired" or "audit_failed"). A ready gateway may
// still refuse every request its policy denies, and the next request may
// still fail; this is an observation, not a promise.
func (c *Controller) Admission() string {
	snapshot := c.served.Load()
	if snapshot == nil {
		return AdmissionUnavailable
	}
	switch snapshot.state {
	case store.ModeNormal:
	case store.ModeBootstrap, store.ModeRecovery, stateStopping, stateStopped:
		return snapshot.state
	default:
		return AdmissionUnavailable
	}
	g := snapshot.generation
	switch {
	case g == nil:
		return AdmissionUnavailable
	case g.Lapsed(c.clock):
		return AdmissionExpired
	case c.audit.Failed():
		return AdmissionAuditFailed
	}
	return AdmissionReady
}

// unavailable withdraws the published generation. code, a fixed word, becomes
// the state the Admin API reports; detail, which may hold driver text, goes
// only to the log and the security record.
// A state a later read can clear is retried (scheduleRetry).
func (c *Controller) unavailable(code, detail string) {
	c.serve(code, nil)
	c.logger.Error("protected admission unavailable", "reason", code, "detail", detail)
	c.audit.Record(audit.Event{Kind: "controller.unavailable", Reason: code, Error: detail})
	c.scheduleRetry(code)
}

// ready reports whether mutations can be processed: the database is open and
// its authority was read, whatever the deployment mode.
func (c *Controller) ready() bool {
	state := c.mode()
	return c.store != nil && (state == store.ModeNormal || state == store.ModeBootstrap || state == store.ModeRecovery)
}

// State returns the deployment mode, or the reason no authority is served.
// It does not wait for c.mu, so a health check or an Admin API read is not
// held behind a slow mutation.
func (c *Controller) State() string { return c.mode() }

// mode reads the deployment mode; "" before the first is set.
func (c *Controller) mode() string {
	snapshot := c.served.Load()
	if snapshot == nil {
		return ""
	}
	return snapshot.state
}
