// The bound of a stop: it holds whatever does not end, the answer names that, and
// the locks stay with whoever can still change the files.

package controller

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// lines passes each log line on to a test.
type lines chan string

func (l lines) Write(p []byte) (int, error) {
	l <- string(p)
	return len(p), nil
}

func TestStopEndsAtItsBound(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		// hold keeps something of c from ending until free closes; sign, if set,
		// is the signer of c's checkpoints.
		hold func(t *testing.T, c *Controller, free <-chan struct{})
		sign func(free <-chan struct{}) audit.Signer
		step string // what the answer at the bound names
		log  bool   // the security log has ended by then
	}{
		"a request": {hold: func(t *testing.T, c *Controller, free <-chan struct{}) {
			if !c.audit.Register() {
				t.Fatal("no producer could register")
			}
			go func() {
				<-free
				c.audit.Release()
			}()
		}, step: audit.StepProducers},
		"a change under the lock": {hold: func(_ *testing.T, c *Controller, free <-chan struct{}) {
			held := make(chan struct{})
			go c.task(func() {
				c.mu.Lock()
				defer c.mu.Unlock()
				close(held)
				<-free
			})
			<-held
		}, step: audit.StepProducers},
		"the writer": {sign: func(free <-chan struct{}) audit.Signer {
			return func([]byte) (string, []byte, error) {
				<-free
				return "key", []byte("signature"), nil
			}
		}, step: audit.StepClosing},
		"a database user": {hold: func(_ *testing.T, c *Controller, free <-chan struct{}) {
			c.permitWG.Go(func() { <-free })
		}, step: "wait for the background workers", log: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{})
			cfg, free, logged := e.controllerConfig(), make(chan struct{}), make(lines, 64)
			if tc.sign != nil {
				cfg.AuditSigner = tc.sign(free)
			}
			c, err := Prepare(cfg, slog.New(slog.NewTextHandler(logged, nil)))
			if err == nil {
				err = c.Open()
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.hold != nil {
				tc.hold(t, c, free)
			}
			over, cancel := context.WithCancel(t.Context())
			cancel()
			started := time.Now()
			err = c.StopWithin(over)
			if took := time.Since(started); took < audit.AuditDrainWait || took > audit.AuditDrainWait+3*time.Second {
				t.Errorf("the stop answered after %s, want its bound of %s", took, audit.AuditDrainWait)
			}
			if named := openSteps(err); !slices.Contains(named, tc.step) {
				t.Errorf("the answer at the bound: %v, want it to name %q", err, tc.step)
			}
			if again := time.Now(); c.Stop() == nil || time.Since(again) > time.Second {
				t.Errorf("a call past the bound took %s, or found a clean stop", time.Since(again))
			}
			assertHeld(t, cfg, !tc.log)
			close(free)
			<-c.stop.ended
			err = c.Stop()
			if _, open := errors.AsType[*openStep](err); open || !errors.Is(err, errOverdue) || errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("the result: %v, want %v and the permission use saved", err, errOverdue)
			}
			// Everything is logged before the end.
			reported := false
			for len(logged) > 0 {
				reported = strings.Contains(<-logged, "the stop ended after its bound") || reported
			}
			if !reported {
				t.Error("nothing was logged about the late end")
			}
			e.own(cfg) // everything is free again
		})
	}
}

// openSteps are the steps that err says a stop has not ended: the controller's and,
// while the log ends, the log's.
func openSteps(err error) []string {
	var steps []string
	if open, ok := errors.AsType[*openStep](err); ok {
		steps = append(steps, open.step)
	}
	if log, ok := errors.AsType[*audit.Incomplete](err); ok {
		for _, failure := range log.Steps {
			steps = append(steps, failure.Step)
		}
	}
	return steps
}

// assertHeld fails unless the deployment lock is held, and the security log's lock
// too when log is set.
func assertHeld(t *testing.T, cfg Config, log bool) {
	t.Helper()
	lock, err := store.LockDeployment(cfg.Database)
	if !errors.Is(err, store.ErrHeld) {
		t.Errorf("the deployment lock while the stop goes on: %v, want %v", err, store.ErrHeld)
	}
	if err == nil {
		t.Error(lock.Close())
	}
	owner, err := securitylog.Own(cfg.AuditLog)
	if errors.Is(err, securitylog.ErrHeld) != log {
		t.Errorf("the security log's lock while the stop goes on: %v, want it held: %t", err, log)
	}
	if err == nil {
		if err := owner.Close(); err != nil {
			t.Error(err)
		}
	}
}

// A request holds the stop up. The timers, retries and checks of the controller
// that come due meanwhile do nothing, while the request still hands its record
// over, which precedes audit.closed.
func TestNoBackgroundWorkBeginsDuringTheDrain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := storetest.Protected()
	storetest.Seed(t, e.database, p, storetest.Options{})
	c := e.own(e.controllerConfig())
	stale, err := compile.Compile(p, 1, time.Now().Add(-time.Second), policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.publishGeneration(stale)
	c.mu.Unlock()
	if !c.audit.Register() {
		t.Fatal("no producer could register")
	}
	stopped := make(chan error, 1)
	go func() { stopped <- c.Stop() }()
	for c.audit.Register() {
		c.audit.Release()
	}
	c.task(func() { t.Error("a task began after the registration had closed") })
	c.Expired(stale)
	c.expire(stale)
	c.retryAuthority()
	if mode := c.mode(); mode != store.ModeNormal {
		t.Errorf("the controller's work moved the mode to %q", mode)
	}
	<-time.After(100 * time.Millisecond) // for a stop that does not wait to go on
	last := audit.Event{Kind: audit.RequestForwarded, RequestID: "in-progress", Roles: []string{"READER"}, Operation: "read-a", Time: time.Now()}
	c.audit.Record(last)
	c.observations.Record(last)
	c.audit.Release()
	if err := <-stopped; err != nil {
		t.Errorf("the stop: %v", err)
	}
	if n := storetest.Int(t, e.database, `SELECT count(*) FROM permit_use`); n != 1 {
		t.Errorf("%d permissions stored as used, want that of the last request", n)
	}
	data, err := os.ReadFile(c.config.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	record, closed := strings.Index(string(data), "in-progress"), strings.Index(string(data), audit.KindClosed)
	if record < 0 || closed < record || strings.Contains(string(data), "controller.unavailable") {
		t.Errorf("the record of the request at %d, audit.closed at %d:\n%s", record, closed, data)
	}
}

// A Start that was under way when the stop began serves nothing: the stop no longer
// looks for its listener.
func TestStartRacingTheStopServesNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{})
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := e.controllerConfig()
	cfg.AdminListen = free.Addr().String()
	if err := free.Close(); err != nil {
		t.Fatal(err)
	}
	c := e.own(cfg)
	c.BeginStop()
	c.mu.Lock()
	err = c.startAdmin(http.NotFoundHandler())
	c.mu.Unlock()
	if !errors.Is(err, ErrStopped) {
		t.Errorf("a start under way when the stop began: %v, want %v", err, ErrStopped)
	}
	again, err := net.Listen("tcp", cfg.AdminListen)
	if err != nil {
		t.Fatalf("the admin address after the refused start: %v", err)
	}
	if err := again.Close(); err != nil {
		t.Error(err)
	}
}
