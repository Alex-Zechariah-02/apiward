// The security log of a controller counts as failed once its writer has made no
// progress for the configured wait.

package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

func TestBlockedWriterFailsTheLog(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{})
	signing, resume := make(chan struct{}), make(chan struct{})
	cfg := e.controllerConfig()
	cfg.AuditTimeout, cfg.AuditMaxBytes = MinAuditWait, MinAuditBytes
	first := true
	cfg.AuditSigner = func([]byte) (string, []byte, error) {
		if first {
			first = false
			close(signing)
			<-resume
		}
		return "key", []byte("signature"), nil
	}
	c := e.own(cfg)
	// The first rotation asks for a signature.
	for blocked := false; !blocked; {
		ctx, cancel := context.WithTimeout(t.Context(), cfg.AuditTimeout)
		err := c.Audit().Commit(ctx, audit.Event{Kind: audit.RequestRejected, Path: strings.Repeat("a", audit.MaxLoggedPath)})
		cancel()
		if err != nil && !errors.Is(err, audit.ErrTimedOut) {
			t.Fatal(err)
		}
		select {
		case <-signing:
			blocked = true
		default:
		}
	}
	wantFailed(t, c, true)
	close(resume)
	wantFailed(t, c, false)
}

func wantFailed(t *testing.T, c *Controller, want bool) {
	t.Helper()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	limit := time.After(10 * time.Second)
	for c.Audit().Failed() != want {
		select {
		case <-tick.C:
		case <-limit:
			t.Fatalf("the log's failed state never became %t", want)
		}
	}
}
