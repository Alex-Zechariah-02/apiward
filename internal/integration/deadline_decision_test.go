// Decisions at and around the provisional deadline.

package integration

import (
	"fmt"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// Without its timer (fault build), an expired provisional base still
// admits nothing: a confirmation at the decision instant is refused and
// rolls it back, and under traffic the first refused request makes the
// controller roll back, once, however many requests see the expiry at once.
func TestExpiredProvisionalAdmitsNothing(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	offset := filepath.Join(t.TempDir(), "wall-offset")
	setOffset(t, offset, 0)
	total := time.Duration(0)
	advance := func(step time.Duration) {
		total += step
		setOffset(t, offset, total)
	}
	e.Start(gatewaytest.Binaries.Fault, "GATEWAY_FAULT=no-deadline-timer", "GATEWAY_WALL_OFFSET="+offset)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)

	// A late confirmation, with nothing else having noticed the deadline.
	_, late := e.ProvisionalFrom(harness, e.CpaCandidate(), 1, 2, "late-confirmation")
	advance(2100 * time.Millisecond)
	if s := e.Status(); s.Provisional != late.Provisional {
		t.Fatalf("something other than the confirmation ended the provisional base: %+v", s)
	}
	code, outcome, body := e.Resolve(harness, "confirm", late.Provisional, `"r1"`, "late-confirmation-confirm")
	if code != http.StatusConflict || outcome.Reason != "DEADLINE_PASSED" {
		t.Fatalf("late confirmation: %d %s", code, body)
	}
	if s := e.Status(); s.Confirmed != 1 || s.Provisional != 0 || s.Revision != 1 {
		t.Fatalf("status after the late confirmation: %+v", s)
	}
	expectEnforced(e, false, "")

	// Traffic across the deadline. bob may write /a/item only under the
	// candidate; no write sent at or after the deadline may be admitted.
	_, expiring := e.ProvisionalFrom(harness, e.CpaCandidate(), 1, 60, "late-timer-traffic")
	bobToken := "Bearer " + gatewaytest.Issuer.TokenFor(t, "bob")
	e.ResetReceivers()
	type writePhase string
	const (
		before  writePhase = "before"
		expired writePhase = "expired"
		base    writePhase = "base"
	)
	var admittedBefore, refusedAfter, baseAfter int
	phase := before
	count := func(code int) {
		switch {
		case code == http.StatusOK && phase != before:
			t.Fatalf("write in the %s phase was admitted", phase)
		case code == http.StatusOK:
			admittedBefore++
		case code == http.StatusServiceUnavailable && phase == expired:
			refusedAfter++
		case code == http.StatusForbidden && phase == base:
			baseAfter++
		default:
			t.Fatalf("write in the %s phase: %d", phase, code)
		}
	}
	write := func() int {
		code, _ := e.Request(http.MethodPost, "/a/item", "application/json", `{}`, "Authorization", bobToken)
		count(code)
		return code
	}
	for range 3 {
		write()
	}
	advance(61 * time.Second)
	phase = expired
	// The timer is held, so the expired generation still stands: this write
	// must be refused, and it is what makes the controller roll back.
	if refusedAfter == 0 {
		if code := write(); code != http.StatusServiceUnavailable {
			t.Fatalf("the first write past the deadline: %d, want 503", code)
		}
	}
	gatewaytest.WaitFor(t, time.Now().Add(5*time.Second), "the rollback after the expired write", func() bool { return e.Status().Provisional == 0 })
	phase = base
	for range 3 {
		write()
	}
	if admittedBefore == 0 || refusedAfter == 0 || baseAfter == 0 {
		t.Fatalf("admitted before %d, refused after %d, base policy after %d", admittedBefore, refusedAfter, baseAfter)
	}
	for _, r := range e.C.Receipts() {
		if r.Generation != expiring.Generation {
			t.Fatalf("C received a request of generation %s", r.Generation)
		}
	}
	if n := e.C.Count(); n != admittedBefore {
		t.Fatalf("C received %d writes, %d were admitted", n, admittedBefore)
	}

	// Many requests see the expiry at once; one rollback happens.
	e.ProvisionalFrom(harness, e.CpaCandidate(), 1, 60, "late-timer-crowded")
	advance(61 * time.Second)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 20 {
		wg.Go(func() {
			<-start
			e.Get("/b/x", "Authorization", bobToken)
		})
	}
	close(start)
	wg.Wait()
	gatewaytest.WaitFor(t, time.Now().Add(5*time.Second), "the rollback after concurrent expiry", func() bool { return e.Status().Provisional == 0 })
	expectEnforced(e, false, "")

	e.Stop()
	list := storedActivations(t, e.Database)
	if len(list) != 3 {
		t.Fatalf("stored activations %+v", list)
	}
	for _, a := range list {
		if a.Disposition != store.DispositionTimedOut || a.Resolution != fmt.Sprintf("auto-rollback:%d", a.Revision) || a.ResolvedAt.Before(a.Deadline) {
			t.Fatalf("activation %+v", a)
		}
	}
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT COUNT(*) FROM transition WHERE id LIKE 'auto-rollback:%' AND outcome = 'committed'`); n != 3 {
		t.Fatalf("%d automatic rollbacks, want 3", n)
	}
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT COUNT(*) FROM transition WHERE kind = 'cpa.confirm' AND outcome = 'committed'`); n != 0 {
		t.Fatalf("%d confirmations committed", n)
	}
}

// Confirmations sent just before, at and just after the deadline
// are decided by the controller's clock at the moment it decides: a committed
// confirmation was decided before the deadline, and anything decided at or
// after it times out instead. The timer is disabled so the decision instant
// is the only arbiter.
func TestDecisionAtDeadline(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	offset := filepath.Join(t.TempDir(), "wall-offset")
	setOffset(t, offset, 0)
	total := time.Duration(0)
	advance := func(step time.Duration) {
		total += step
		setOffset(t, offset, total)
	}
	e.Start(gatewaytest.Binaries.Fault, "GATEWAY_FAULT=no-deadline-timer", "GATEWAY_WALL_OFFSET="+offset)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)

	confirmed := int64(1)
	answers := map[int64]int{}
	for i, after := range []bool{false, false, true, true, true} {
		_, activated := e.ProvisionalFrom(harness, e.CpaCandidate(), confirmed, 60, fmt.Sprintf("boundary-round-%02d", i))
		if after {
			advance(61 * time.Second)
		}
		code, outcome, body := e.Resolve(harness, "confirm", activated.Provisional, gatewaytest.RevisionTag(confirmed), fmt.Sprintf("boundary-confirm-%02d", i))
		switch {
		case code == http.StatusOK && outcome.Disposition == store.DispositionConfirmed && !after:
			confirmed = activated.Provisional
		case code == http.StatusConflict && outcome.Reason == "DEADLINE_PASSED" && after:
		default:
			t.Fatalf("after %t: %d %s", after, code, body)
		}
		answers[activated.Provisional] = code
	}

	e.Stop()
	stored := map[int64]store.ActivationRecord{}
	for _, a := range storedActivations(t, e.Database) {
		stored[a.Revision] = a
	}
	if len(stored) != len(answers) {
		t.Fatalf("%d stored activations for %d answered confirmations", len(stored), len(answers))
	}
	for revision, code := range answers {
		a, found := stored[revision]
		if !found {
			t.Fatalf("no stored activation for the answered confirmation of revision %d", revision)
		}
		switch a.Disposition {
		case store.DispositionConfirmed:
			if !a.ResolvedAt.Before(a.Deadline) || code != http.StatusOK {
				t.Fatalf("confirmed activation %+v decided at or after its deadline (answer %d)", a, code)
			}
		case store.DispositionTimedOut:
			if a.ResolvedAt.Before(a.Deadline) || code != http.StatusConflict {
				t.Fatalf("timed-out activation %+v decided before its deadline (answer %d)", a, code)
			}
		default:
			t.Fatalf("activation %+v", a)
		}
	}
}

// A restart before the deadline restores the provisional base with
// the same deadline; a gateway stopped across the deadline rolls back before
// it admits its first request.
func TestRestartAroundDeadline(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)

	_, kept := e.ProvisionalFrom(harness, e.CpaCandidate(), 1, 60, "restart-before-deadline")
	e.Stop()
	e.Start(gatewaytest.Binaries.Plain)
	harness = e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	s := e.Status()
	if s.Provisional != kept.Provisional || !s.Deadline.Equal(kept.Deadline) || !s.NotAfter.Equal(kept.Deadline) {
		t.Fatalf("status after restart %+v, activation %+v", s, kept)
	}
	expectEnforced(e, true, s.Generation)
	if code, _, body := e.Resolve(harness, "rollback", kept.Provisional, `"r1"`, "restart-before-rollback"); code != http.StatusOK {
		t.Fatalf("rollback: %d %s", code, body)
	}

	_, expiring := e.ProvisionalFrom(harness, e.CpaCandidate(), 1, 2, "restart-after-deadline")
	e.Stop()
	offset := filepath.Join(e.Dir, "wall-offset")
	setOffset(t, offset, time.Until(expiring.Deadline)+500*time.Millisecond)
	e.Start(gatewaytest.Binaries.Fault, "GATEWAY_WALL_OFFSET="+offset)
	// The very first request after the restart is decided by the base.
	e.ResetReceivers()
	code, _ := e.Request(http.MethodPost, "/a/item", "application/json", `{}`, "Authorization", "Bearer "+gatewaytest.Issuer.TokenFor(t, "bob"))
	if code != http.StatusForbidden {
		t.Fatalf("first request after restarting past the deadline: %d, want 403", code)
	}
	e.AssertReceipts(0, 0, 0)
	if s := e.Status(); s.Revision != 1 || s.Provisional != 0 || s.Confirmed != 1 {
		t.Fatalf("status %+v", s)
	}
	expectEnforced(e, false, "")
	e.Stop()
	list := storedActivations(t, e.Database)
	if len(list) != 2 || list[1].Disposition != store.DispositionTimedOut || list[1].ResolvedBy != "controller" || list[1].ResolvedAt.Before(list[1].Deadline) {
		t.Fatalf("stored activations %+v", list)
	}
}
