// An outcome that a file holds although its save was not acknowledged. The next
// reconciliation finds it, and the stop after that is a clean one.

package controller

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

func TestFoundOutcomeIsNoLongerOwed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
	cfg := e.controllerConfig()
	c := e.own(cfg)
	c.mu.Lock()
	wait := c.config.AuditTimeout
	withdrawn := false
	// Each try is a change of its own, until one is withdrawn before it is written.
	for i := 0; !withdrawn && i < 200; i++ {
		record := store.TransitionRecord{ID: fmt.Sprintf("late-%d", i), Kind: store.KindPublish, Actor: "admin", Target: "policy", Digest: "d", Reason: reasonStale}
		if err := c.store.RecordRejection(t.Context(), record, c.clock.Now()); err != nil {
			t.Fatal(err)
		}
		c.config.AuditTimeout = time.Nanosecond
		err := c.settleAudit(t.Context(), record.ID, rejectionEvent(record))
		c.config.AuditTimeout = wait
		if withdrawn = errors.Is(err, audit.ErrTimedOut) && !errors.Is(err, audit.ErrTaken); withdrawn {
			c.audit.Record(rejectionEvent(record))
		}
	}
	if !withdrawn {
		t.Fatal("no record was withdrawn")
	}
	if err := c.audit.Commit(t.Context(), audit.Event{Kind: audit.RequestAdmitted}); err != nil {
		t.Fatal(err)
	}
	c.reconcile(c.clock.Now())
	mode := c.mode()
	c.mu.Unlock()
	if mode != store.ModeNormal {
		t.Fatalf("state %q, want normal", mode)
	}
	if err := c.Stop(); err != nil {
		t.Errorf("the stop after every outcome was found: %v", err)
	}
}
