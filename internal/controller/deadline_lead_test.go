//go:build faultinject

// A refused deadline change keeps no wall-clock lead: a forward clock step
// during it leaves trusted time where the host clock is once the step ends.

package controller

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

func TestRefusedDeadlineKeepsNoClockLead(t *testing.T) {
	// Serial: it sets the process environment and reads the process-wide clock lead.
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
	c := e.own(e.controllerConfig())
	offset := filepath.Join(t.TempDir(), "wall-offset")
	step := func(ms string) {
		t.Helper()
		if err := os.WriteFile(offset, []byte(ms), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	step("0")
	t.Setenv("GATEWAY_WALL_OFFSET", offset)
	before := time.Until(compile.TrustedNow())
	stale := func(id, kind string) store.TransitionRecord {
		r := store.TransitionRecord{ID: id, Kind: kind, Actor: "admin", Target: "deadline", Digest: id}
		r.Expected.Int64, r.Expected.Valid = 99, true
		return r
	}
	step("3600000")
	if result, status := c.CreateOverride(context.Background(), stale("override", "tpo.create"), permitOverride(store.OverrideException, "READER", "write-a", 60)); status == http.StatusOK {
		t.Fatalf("override on a stale revision committed: %+v", result)
	}
	if result, status := c.Activate(context.Background(), stale("activate", store.KindActivate), 1, "", 60); status == http.StatusOK {
		t.Fatalf("activation on a stale revision committed: %+v", result)
	}
	step("0")
	if lead := time.Until(compile.TrustedNow()) - before; lead > time.Minute {
		t.Fatalf("refused deadline changes kept a %v clock lead", lead.Round(time.Second))
	}
}
