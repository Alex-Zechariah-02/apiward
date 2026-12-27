// The beginning of a stop waits for nothing, also while work holds the
// controller's lock, and that work brings no policy back.

package controller

import (
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// A request that finds its generation expired asks for a check and goes on, also
// while work holds the lock: it could otherwise not end during a stop.
func TestExpiredWaitsForNoWork(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{})
	c := e.own(e.controllerConfig())
	c.mu.Lock()
	defer c.mu.Unlock()
	asked := make(chan struct{})
	go func() {
		c.Expired(c.generation())
		close(asked)
	}()
	select {
	case <-asked:
	case <-time.After(ShutdownWait):
		t.Fatal("the request waited for the work that holds the lock")
	}
}

func TestBeginStopWaitsForNoWork(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{})
	c := e.own(e.controllerConfig())
	g := c.Current()
	if g == nil {
		t.Fatal("no generation is published")
	}
	c.mu.Lock()
	begun := make(chan struct{})
	go func() {
		c.BeginStop()
		close(begun)
	}()
	select {
	case <-begun:
	case <-time.After(ShutdownWait):
		c.mu.Unlock()
		t.Fatal("the beginning of the stop waited for the work that holds the lock")
	}
	// The change that holds the lock goes on to its end and publishes.
	c.publishGeneration(g)
	c.mu.Unlock()
	if c.Current() != nil || c.Admission() != stateStopping || c.State() != stateStopping {
		t.Errorf("after the stop began: generation %v, admission %q, state %q", c.Current(), c.Admission(), c.State())
	}
	if seen := c.Observe(t.Context()); seen.Generation != nil || seen.State != stateStopping {
		t.Errorf("an observation after the stop began shows %v in %q", seen.Generation, seen.State)
	}
}
