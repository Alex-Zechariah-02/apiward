// Stop's result when the final permission-use save fails.

package controller

import (
	"database/sql"
	"log/slog"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// A store without the schema makes the final permission-use save fail; Stop
// reports it rather than only logging it. The controller's first store is
// closed only after Stop, so closing it is never the failure Stop reports.
func TestStopReportsPermitUseSaveFailure(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{})
	c, err := Prepare(e.controllerConfig(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Open(); err != nil {
		t.Fatal(err)
	}
	original := c.store
	stopped := false
	replaced := false
	t.Cleanup(func() {
		if !stopped {
			if err := c.Stop(); err != nil {
				t.Errorf("stopping the controller: %v", err)
			}
		}
		if replaced {
			if err := original.Close(); err != nil {
				t.Errorf("closing the replaced store: %v", err)
			}
		}
	})
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.store = store.Adopt(db)
	c.mu.Unlock()
	replaced = true

	err = c.Stop()
	stopped = true
	if err == nil {
		t.Fatal("Stop succeeded when the permission-use save failed")
	}
}
