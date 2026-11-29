// Idempotent replay: a change retried with its key gets the first answer,
// a refusal's field included.

package controller

import (
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

func TestReplayedRefusalNamesItsField(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{})
	c := e.own(e.controllerConfig())
	refused := store.TransitionRecord{ID: "admin:alice:0123456789abcdef", Kind: "candidate.create", Actor: "alice", Target: "candidate", Digest: "d"}
	first, firstStatus := c.reject(t.Context(), refused, "SCHEMA_INVALID", "operations[2].rate", time.Now())
	again, status, found := c.replay(t.Context(), refused)
	if !found || status != firstStatus || again.Reason != first.Reason || again.Field != first.Field || again.Field != "operations[2].rate" {
		t.Fatalf("retried refusal %+v (%d, found %t), first %+v (%d)", again, status, found, first, firstStatus)
	}
}
