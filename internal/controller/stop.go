// The stop of a controller. BeginStop ends admission and changes of authority at
// once and waits for nothing. Stop then runs one sequence: the Admin API's
// listener ends within the caller's grace, the bound of the rest starts, every
// handler and task that can still write a record or read the database returns,
// the permission use is saved, the audit log ends, the database closes and the
// deployment lock goes back last.

package controller

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// ErrStopped refuses work on a controller that Stop has ended.
var ErrStopped = errors.New("controller stopped")

// ShutdownWait bounds how long Stop waits for admin requests in progress; the
// native gateway waits that long for the requests of both its listeners
// together.
const ShutdownWait = 5 * time.Second

// DrainMessage is the log line that Stop writes when it starts to wait for the
// audit records still pending.
const DrainMessage = "draining the audit log"

// gate orders the beginning of a stop with what Open and Start hand over, so the
// stop needs no lock that work can hold: mu is held for assignments only.
type gate struct {
	mu       sync.Mutex
	stopping atomic.Bool  // a stop has begun; set under mu, never cleared
	admin    *http.Server // nil until Start hands it over
}

// BeginStop ends protected admission and every change of authority, and waits
// for nothing: from its return on, a request that has not captured a generation
// yet is refused, a mutation that has not begun and Start are refused, and the
// deadline timer and the retries change nothing any more. The controller's own
// work under the lock is told to end. A request that captured a generation
// earlier runs to its end with it. Stop begins with it; the native gateway calls
// it after its data plane stops accepting connections.
func (c *Controller) BeginStop() {
	c.gate.mu.Lock()
	c.gate.stopping.Store(true)
	c.gate.mu.Unlock()
	c.deadline.end()
	c.observations.Close()
}

// stopped reports whether a stop has begun.
func (c *Controller) stopped() bool { return c.gate.stopping.Load() }

// Stopping is closed as soon as a stop begins.
func (c *Controller) Stopping() <-chan struct{} { return c.deadline.life.Done() }

// Stop begins the stop (see BeginStop), shuts the Admin API down, waiting at
// most ShutdownWait for admin requests in progress, and then waits at most
// AuditDrainWait for the rest (see shutdown). It returns nil only when every
// step was completed within that. It also releases a controller that was never
// started. Stop may be called any number of times, also concurrently: the
// controller stops once. A call that returns at the bound says what is still
// open; the stop goes on, and a later call returns its state then.
func (c *Controller) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), ShutdownWait)
	defer cancel()
	return c.StopWithin(ctx)
}

// StopWithin is Stop with grace bounding the wait for admin requests in
// progress; the native gateway shares that bound with its data plane. Only the
// first call's grace counts.
func (c *Controller) StopWithin(grace context.Context) error {
	c.stop.run(func() { c.shutdown(grace) })
	return c.stop.wait()
}

// Unfinished says, without waiting, what a stop in progress still has open, and
// after its end what it could not do; nil before the stop and after a clean one.
func (c *Controller) Unfinished() error { return c.stop.state() }

// shutdown is the one stop of the controller.
func (c *Controller) shutdown(grace context.Context) {
	s := c.stop
	c.BeginStop()
	c.gate.mu.Lock()
	admin, log := c.gate.admin, c.audit
	c.gate.mu.Unlock()
	s.do("stop the admin listener", func() error { return stopAdmin(grace, admin) })
	// The listeners are done, or their grace has ended. Nothing that can wait may
	// come between that and the start of the bound.
	s.start()
	if log != nil {
		pending, _ := log.Unconfirmed()
		idle := s.drain(log)
		c.logger.Info(DrainMessage, "pending", pending)
		s.do("wait for requests and background work", func() error {
			<-idle
			return nil
		})
	}
	var held holdings
	s.do("take the controller lock", func() error {
		held = c.retire()
		return nil
	})
	s.do("wait for the background workers", func() error {
		c.adminWG.Wait()
		c.expiryWG.Wait()
		c.permitWG.Wait()
		return nil
	})
	s.do("save the permission use", func() error {
		// Its own bound: a stop that is late already still saves it.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(grace), ShutdownWait)
		defer cancel()
		return c.savePermitUse(ctx, held.store)
	})
	s.release(grace, held)
}

// retire ends the last phase and returns what the controller still holds. No
// producer is left, so nothing arms a timer after it.
func (c *Controller) retire() holdings {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.phase = phaseStopped
	c.serve(stateStopped, nil)
	if c.deadline.timer != nil {
		c.deadline.timer.Stop()
	}
	c.stopRetry()
	return holdings{log: c.audit, store: c.store, lock: c.ownership}
}

// adopt hands what Open acquired to the controller, whose stop then releases it;
// false once a stop has begun, which no longer looks for it.
func (c *Controller) adopt(h holdings) bool {
	c.gate.mu.Lock()
	defer c.gate.mu.Unlock()
	if c.stopped() {
		return false
	}
	c.ownership, c.audit, c.store = h.lock, h.log, h.store
	return true
}

// adoptAdmin is adopt for the Admin API's server.
func (c *Controller) adoptAdmin(admin *http.Server) bool {
	c.gate.mu.Lock()
	defer c.gate.mu.Unlock()
	if c.stopped() {
		return false
	}
	c.gate.admin = admin
	return true
}

// failOpen releases what an Open that ends with cause had acquired.
func (c *Controller) failOpen(ctx context.Context, cause error, h holdings) error {
	s := newSequence(c.logger)
	s.start()
	s.run(func() { s.release(ctx, h) })
	return errors.Join(cause, s.wait())
}

// task runs work of the controller's own, such as a timer's, as a producer of
// audit records; once the stop has closed the registration it does nothing.
func (c *Controller) task(work func()) {
	if !c.audit.Register() {
		return
	}
	defer c.audit.Release()
	work()
}
