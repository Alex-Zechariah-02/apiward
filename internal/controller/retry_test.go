// Recovery retries of the stored authority: one at a time, and only for a
// state a later read can clear.

package controller

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// docs/logs.md lists every outage code below that is not a stored mode, and
// only the failures that can pass on their own are retried.
func TestOutagesAreDocumented(t *testing.T) {
	t.Parallel()
	page, err := os.ReadFile(filepath.Join("..", "..", "docs", "logs.md"))
	if err != nil {
		t.Fatal(err)
	}
	documented := ""
	for line := range strings.Lines(string(page)) {
		if strings.HasPrefix(line, "- The state codes of `controller.unavailable`") {
			documented = line
		}
	}
	for state, retried := range map[outage]bool{
		stateStore: true, StateReconcile: true, stateClock: true,
		stateRollback: false, stateDeadline: false, stateIncomplete: false, statePolicy: false,
		store.ModeBootstrap: false, store.ModeRecovery: false,
	} {
		if got := retryable(state); got != retried {
			t.Errorf("%s: retried %v, want %v", state, got, retried)
		}
		mode := state == store.ModeBootstrap || state == store.ModeRecovery
		if !mode && !strings.Contains(documented, "`"+string(state)+"`") {
			t.Errorf("docs/logs.md does not list %s among the state codes", state)
		}
	}
}

// A state no retry clears arms nothing, and a pending retry is not replaced
// or its pause doubled by another request for one.
func TestScheduleRetryArmsOnce(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
	c := e.own(e.controllerConfig())
	c.mu.Lock()
	defer c.mu.Unlock()
	c.scheduleRetry(statePolicy)
	if c.retry != nil {
		t.Fatal("a retry armed for a state no retry clears")
	}
	c.scheduleRetry(stateStore)
	first, pause := c.retry, c.retryWait
	if first == nil {
		t.Fatal("no retry armed for an unavailable store")
	}
	c.scheduleRetry(stateStore)
	if c.retry != first || c.retryWait != pause {
		t.Fatalf("a second request replaced the pending retry (pause %v, then %v)", pause, c.retryWait)
	}
	c.stopRetry()
}
