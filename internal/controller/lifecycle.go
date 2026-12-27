// Controller start, stop and admission state.

package controller

import (
	"errors"
	"net/http"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// ErrStarted refuses Start after Start succeeded.
var ErrStarted = errors.New("controller already started")

// phase is the controller's lifecycle, changed only under mu. Open moves
// prepared to opening, then to open (or back to prepared when it fails);
// Start moves open to started; the stop, which gate tells from its first
// moment, moves any phase to stopped. Every other change is refused, so no
// phase is entered twice.
type phase uint8

const (
	phasePrepared phase = iota
	phaseOpening
	phaseOpen
	phaseStarted
	phaseStopped
)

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

// ready reports, with mu held, whether a mutation can begin: no stop has begun,
// the database is open and its authority was read, whatever the deployment mode.
func (c *Controller) ready() bool {
	state := c.mode()
	return !c.stopped() && c.store != nil && (state == store.ModeNormal || state == store.ModeBootstrap || state == store.ModeRecovery)
}

// State returns the deployment mode, or the reason no authority is served.
// It does not wait for c.mu, so a health check or an Admin API read is not
// held behind a slow mutation.
func (c *Controller) State() string {
	snapshot := c.view()
	if snapshot == nil {
		return ""
	}
	return snapshot.state
}

// mode reads the deployment mode for work that holds the lock, which goes on in
// the mode it began in when a stop begins; "" before the first is set.
func (c *Controller) mode() string {
	snapshot := c.served.Load()
	if snapshot == nil {
		return ""
	}
	return snapshot.state
}
