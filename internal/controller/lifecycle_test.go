// Controller lifecycle (prepare, open, start, stop and their refused orders),
// the deadline timer and generations that expire without a stored deadline.

package controller

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// Stop ends the deadline timer: a provisional base whose deadline passes
// after the controller stopped is not rolled back by it, and the next owner
// rolls it back at startup, once.
func TestStopEndsDeadlineTimer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, stopEndsDeadlineTimer)
}

func stopEndsDeadlineTimer(t *testing.T) {
	e := newEnv(t)
	provisional := storetest.Policy(true)
	// The bubble's clock stands still while the controller opens and stops.
	deadline := time.UnixMilli(time.Now().Add(10 * time.Second).UnixMilli())
	storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{Provisional: &provisional, Deadline: deadline})

	c := e.own(e.controllerConfig())
	g := c.Current()
	if g == nil || g.Revision() != 2 || !g.NotAfter().Equal(deadline) {
		t.Fatalf("published %+v, want provisional revision 2 until %s", g, deadline)
	}
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	// The deadline's callback is driven here, so no timer work can race the checks.
	synctest.Sleep(time.Until(deadline))
	c.expire(g)
	if n := storetest.Int(t, e.database, `SELECT coalesce(provisional, 0) FROM base`); n != 2 {
		t.Fatalf("provisional %d after the deadline passed while stopped, want 2", n)
	}
	if n := storetest.Int(t, e.database, `SELECT count(*) FROM transition WHERE id LIKE 'auto-rollback:%'`); n != 0 {
		t.Fatalf("%d rollbacks recorded by a stopped controller", n)
	}

	again := e.own(e.controllerConfig())
	if g := again.Current(); g == nil || g.Revision() != 1 || !g.NotAfter().IsZero() {
		t.Fatalf("after restart %+v, want confirmed revision 1", g)
	}
	if err := again.Stop(); err != nil {
		t.Fatal(err)
	}
	if n := storetest.Int(t, e.database, `SELECT count(*) FROM transition WHERE id = 'auto-rollback:2' AND outcome = 'committed' AND audited_at IS NOT NULL`); n != 1 {
		t.Fatalf("%d audited rollbacks, want 1", n)
	}
}

// Stop releases the database and the audit log, also when it is called more
// than once.
func TestStopReleasesDeployment(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{})
	c := e.own(e.controllerConfig())
	for range 2 {
		if err := c.Stop(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.store.Load(context.Background()); err == nil {
		t.Fatal("the database is still open")
	}
	if !c.audit.Closed() {
		t.Fatal("the audit file is still open")
	}
}

// A published generation past its deadline with no stored deadline behind it,
// as a late timer would leave it, is withdrawn rather than served.
func TestExpiredGenerationWithoutDeadlineIsWithdrawn(t *testing.T) {
	e := newEnv(t)
	p := storetest.Policy(false)
	storetest.Seed(t, e.database, p, storetest.Options{})
	c := e.own(e.controllerConfig())
	stale, err := compile.Compile(p, 1, time.Now().Add(-time.Second), policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	c.publishGeneration(stale)
	c.Expired(stale)
	c.expiryWG.Wait()
	if c.Current() != nil {
		t.Fatal("the expired generation is still published")
	}
	if reason := c.State(); reason != "deadline_mismatch" {
		t.Fatalf("reason %q", reason)
	}
}

// State answers while a mutation holds the controller's mutex, so /readyz
// does not fail on a gateway that still serves.
func TestStateWithoutMutex(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{})
	c := e.own(e.controllerConfig())
	c.mu.Lock()
	defer c.mu.Unlock()
	read := make(chan string, 1)
	go func() { read <- c.State() }()
	select {
	case state := <-read:
		if state != "normal" {
			t.Fatalf("state %q", state)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("State waited for the controller's mutex")
	}
}

// A controller stopped before it opened releases nothing it does not hold
// and opens no more; Start before Open is refused.
func TestLifecycleOrder(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{})
	cfg := e.controllerConfig()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.AdminListen = free.Addr().String()
	if err := free.Close(); err != nil {
		t.Fatal(err)
	}
	early, err := Prepare(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := early.Start(http.NotFoundHandler()); err == nil {
		t.Error("Start before Open served the Admin API")
	}
	if err := early.Stop(); err != nil {
		t.Fatalf("stopping a controller that never opened: %v", err)
	}
	if err := early.Open(); err == nil {
		t.Fatal("a stopped controller opened")
	}
	c := e.own(cfg)
	if err := c.Open(); err == nil {
		t.Fatal("an open controller opened again")
	}
	if err := c.Start(http.NotFoundHandler()); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(http.NotFoundHandler()); !errors.Is(err, ErrStarted) {
		t.Fatalf("second Start: %v", err)
	}
}

// A stop racing Open leaves nothing open: whichever ends first, the
// deployment lock is free afterwards.
func TestStopDuringOpenReleasesDeployment(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{})
	for range 20 {
		c, err := Prepare(e.controllerConfig(), slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var openErr error
		wg.Go(func() { openErr = c.Open() })
		c.Stop()
		wg.Wait()
		if openErr != nil && !errors.Is(openErr, ErrStopped) {
			t.Fatalf("Open during the stop race: %v", openErr)
		}
		lock, err := store.LockDeployment(e.database)
		if err != nil {
			t.Fatalf("the deployment stayed held after a stop during Open: %v", err)
		}
		if err := lock.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// A stopped controller refuses to open again, so it never re-reads its
// database or publishes; a mutation refused while it stops is recorded in
// the security log.
func TestStoppedControllerRefuses(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{})
	c := e.own(e.controllerConfig())
	c.BeginStop()
	refused := store.TransitionRecord{ID: "withdraw-during-stop", Kind: "candidate.withdraw", Actor: "admin"}
	if _, status := c.WithdrawCandidate(t.Context(), refused, 1); status != http.StatusServiceUnavailable {
		t.Fatalf("a mutation during the stop answered %d, want 503", status)
	}
	block := store.TransitionRecord{ID: "block-during-stop", Actor: "admin", Target: "cust-001"}
	if _, status := c.Block(t.Context(), block, "test"); status != http.StatusServiceUnavailable {
		t.Fatalf("a control change during the stop answered %d, want 503", status)
	}
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := c.Open(); err == nil || c.Current() != nil {
		t.Fatalf("Open after Stop: %v, generation %v", err, c.Current())
	}
	data, err := os.ReadFile(filepath.Join(e.dir, "audit.log"))
	// Each refusal names the administrator who asked, control changes too.
	for _, id := range []string{"withdraw-during-stop", "block-during-stop"} {
		if err != nil || !bytes.Contains(data, []byte(`"actor":"admin","transition":"`+id+`","reason":"UNAVAILABLE"`)) {
			t.Fatalf("no record of the refused mutation %s (%v):\n%s", id, err, data)
		}
	}
}

// Permission use from the last 30 days survives a stop: a pair used two days
// ago is written back at the stop and read again at the next start.
func TestPermitUseKeptThirtyDays(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
	ctx := context.Background()
	now := time.Now()
	st, err := store.OpenStore(t.Context(), e.database)
	if err != nil {
		t.Fatal(err)
	}
	window := monitor.UseWindowDays * 24 * time.Hour
	recent := [2]string{"READER", "read-a"}
	inside := [2]string{"WRITER", "write-a"}
	outside := [2]string{"READER", "read-b"}
	used := store.PermitUseState{Since: now.Add(-72 * time.Hour), Requests: 1,
		Used: []store.PermitUseRow{
			{Role: recent[0], Operation: recent[1], LastUsed: now.Add(-48 * time.Hour)},
			{Role: inside[0], Operation: inside[1], LastUsed: now.Add(time.Hour - window)},
			{Role: outside[0], Operation: outside[1], LastUsed: now.Add(-time.Hour - window)},
		}}
	err = errors.Join(st.ReplacePermitUse(ctx, used, time.Time{}), st.Close())
	if err != nil {
		t.Fatal(err)
	}
	c := e.own(e.controllerConfig())
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	st, err = store.OpenStore(t.Context(), e.database)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	kept, err := st.LoadPermitUse(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pairs := make(map[[2]string]bool, len(kept.Used))
	for _, r := range kept.Used {
		pairs[[2]string{r.Role, r.Operation}] = true
	}
	if len(kept.Used) != 2 || !pairs[recent] || !pairs[inside] {
		t.Fatalf("after a stop: %+v, want use within the %d-day window kept", kept.Used, monitor.UseWindowDays)
	}
	if pairs[outside] {
		t.Fatalf("after a stop: %+v kept use outside the %d-day window", kept.Used, monitor.UseWindowDays)
	}
}
