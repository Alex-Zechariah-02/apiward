// A stop while the controller's own work holds its lock: the stop ends that
// work and stays within its bound.

package controller

import (
	"context"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// Work that holds the lock until its life ends, as a retry that reads a slow
// archive does, ends with the stop, also when two stops run at once.
func TestStopEndsWorkUnderLock(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{})
	c := e.own(e.controllerConfig())
	held, release := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(release) })
	go func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		close(held)
		select {
		case <-c.deadline.life.Done():
		case <-release:
		}
	}()
	<-held
	ctx, cancel := context.WithTimeout(t.Context(), ShutdownWait)
	defer cancel()
	stopped := make(chan error, 2)
	for range 2 {
		go func() { stopped <- c.StopWithin(ctx) }()
	}
	for range 2 {
		select {
		case err := <-stopped:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * ShutdownWait):
			t.Fatal("the stop waited for the work that holds the lock")
		}
	}
}

// A retry and a reconciliation read under the life that a stop ends, so
// neither restores the authority once the stop has begun.
func TestEndedLifeStopsRecovery(t *testing.T) {
	t.Parallel()
	for name, restore := range map[string]func(*Controller){
		"retry": (*Controller).retryAuthority,
		"reconcile": func(c *Controller) {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.reconcile(c.clock.Now())
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{})
			c := e.own(e.controllerConfig())
			c.mu.Lock()
			c.unavailable(stateStore, "test")
			c.stopRetry()
			c.mu.Unlock()
			blocked := c.blocked.Load()
			c.deadline.end()
			restore(c)
			if c.Current() != nil || c.blocked.Load() != blocked {
				t.Fatal("work outlived the life that a stop ends")
			}
		})
	}
}
