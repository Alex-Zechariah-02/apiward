// Controller start, stop and admission state.

package controller

import (
	"context"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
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

// DrainMessage is the log line that Stop writes when it starts to wait for the
// audit records still pending.
const DrainMessage = "draining the audit log"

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
	// Before the lock: the work that holds it may last until its life ends.
	c.deadline.end()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped() {
		return
	}
	c.phase = phaseStopping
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

// Stopping is closed as soon as a stop begins, before BeginStop waits for the
// work that holds the lock.
func (c *Controller) Stopping() <-chan struct{} { return c.deadline.life.Done() }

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
		c.logger.Info(DrainMessage, "pending", pending)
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
		if c.audit == nil || c.audit.Released() {
			errs = append(errs, c.ownership.Close())
		} else {
			c.audit.AfterRelease(c.ownership.Close)
		}
	}
	return errors.Join(errs...)
}

// ownLog acquires exclusive log ownership; fatal ownership errors (ErrHeld,
// ErrUnsafe) abort startup, while recoverable errors (missing folder,
// permission or storage error) leave the gateway running with the log unavailable.
func ownLog(path string) (*securitylog.Owner, error) {
	owner, err := securitylog.Own(path)
	if err == nil {
		return owner, nil
	}
	if errors.Is(err, securitylog.ErrHeld) || errors.Is(err, securitylog.ErrUnsafe) {
		return nil, err
	}
	return nil, nil
}

func closeOwner(owner *securitylog.Owner) error {
	if owner == nil {
		return nil
	}
	return owner.Close()
}

func openAuditLog(owner *securitylog.Owner, path string, s audit.Settings) *audit.AuditLog {
	if owner != nil {
		return audit.OpenOwned(owner, s)
	}
	return audit.OpenAudit(path, s)
}

// failOpen closes resources opened before an aborted Open in reverse lock order:
// security log first, then database, then deployment lock (only once log released).
func (c *Controller) failOpen(cause error, log *audit.AuditLog, st *store.DB, ownership *os.File) error {
	drain, cancel := context.WithTimeout(context.Background(), audit.AuditDrainWait)
	defer cancel()
	closed := []error{cause, log.Close(drain)}
	if st != nil {
		closed = append(closed, st.Close())
	}
	if log.Released() {
		closed = append(closed, ownership.Close())
	} else {
		log.AfterRelease(ownership.Close)
	}
	return errors.Join(closed...)
}

// unavailable withdraws the published generation. code becomes
// the state the Admin API reports; detail, which may hold driver text, goes
// only to the log and the security record.
// A state a later read can clear is retried (scheduleRetry).
func (c *Controller) unavailable(code outage, detail string) {
	c.serve(string(code), nil)
	c.logger.Error("protected admission unavailable", "reason", code, "detail", detail)
	c.audit.Record(audit.Event{Kind: "controller.unavailable", Reason: string(code), Error: detail})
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
