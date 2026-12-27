// A stop of a running gateway beside a request that outlives the listeners' grace:
// the request is waited for, within a bound of its own.

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// stopGrace is the listeners' grace of these tests, the setting's lower bound.
const stopGrace = time.Second

// heldNative serves a gateway whose one request is at its upstream when it
// returns, and stays there, also without its client, until free closes.
func heldNative(e *gatewaytest.Env, free <-chan struct{}) *nativeGateway {
	e.T.Helper()
	gatewaytest.Seed(e.T, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	settings := e.NativeSettings()
	gatewaytest.Section(settings, "gateway")["shutdown_grace"] = stopGrace.String()
	e.WriteNative(settings)
	cfg, err := loadNativeConfig(e.Config)
	if err != nil {
		e.T.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	d, err := openDeployment(cfg, logger)
	if err != nil {
		e.T.Fatal(err)
	}
	held := make(chan struct{})
	d.enforcement, err = newHandler(d.controller, d.limiter, cfg.limits, func(w http.ResponseWriter, _ *http.Request) error {
		close(held)
		<-free
		w.WriteHeader(http.StatusOK)
		return nil
	})
	if err != nil {
		e.T.Fatal(err)
	}
	g, err := serveDeployment(d, logger)
	if err != nil {
		e.T.Fatal(err)
	}
	go func() {
		// The connection is cut off when the grace ends.
		if resp, err := (&http.Client{Timeout: requestTimeout}).Get("http://" + e.DataAddr + "/a/x"); err == nil {
			if err := resp.Body.Close(); err != nil {
				e.T.Error(err)
			}
		}
	}()
	<-held
	return g
}

// lastKinds are the kinds of the last n records of e's audit log, audit.closed
// included and the chain's own records left out.
func lastKinds(e *gatewaytest.Env, n int) string {
	e.T.Helper()
	data, err := os.ReadFile(e.AuditLog)
	if err != nil {
		e.T.Fatal(err)
	}
	var kinds []string
	for line := range bytes.Lines(bytes.TrimRight(data, "\x00")) { // a log in use ends in zeros
		var record struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(line, &record); err != nil {
			e.T.Fatalf("%q: %v", line, err)
		}
		if record.Kind != audit.KindChain && record.Kind != audit.KindCheckpoint {
			kinds = append(kinds, record.Kind)
		}
	}
	return strings.Join(kinds[max(0, len(kinds)-n):], " ")
}

// The request ends after the grace and before the bound: its record is in the log
// and the log is closed clean. The stop still reports the listener's grace.
func TestStopWaitsForARequestPastTheGrace(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	free := make(chan struct{})
	g := heldNative(e, free)
	stopped := make(chan error, 1)
	go func() { stopped <- g.stop() }()
	select {
	case err := <-stopped:
		close(free)
		t.Fatalf("the stop returned with a request in progress: %v", err)
	case <-time.After(2 * stopGrace):
	}
	close(free)
	err := <-stopped
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, audit.ErrIncomplete) {
		t.Errorf("the stop: %v, want only the data listener's grace", err)
	}
	if kinds := lastKinds(e, 2); kinds != audit.RequestForwarded+" "+audit.KindClosed {
		t.Errorf("the log ends with %q", kinds)
	}
	gatewaytest.AssertDeploymentFree(t, e.Database)
}

// The request does not end: the stop answers at the bound, which starts when the
// grace ends, says what is open and claims no clean end. The deployment stays
// held until the request has ended.
func TestStopAnswersAtTheBoundBesideARequest(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	free := make(chan struct{})
	g := heldNative(e, free)
	started := time.Now()
	err := g.stop()
	const bound = stopGrace + audit.AuditDrainWait
	if took := time.Since(started); took < bound || took > bound+3*time.Second {
		t.Errorf("the stop took %s, want about %s", took, bound)
	}
	if !errors.Is(err, audit.ErrIncomplete) {
		t.Errorf("the stop: %v, want %v", err, audit.ErrIncomplete)
	}
	if kinds := lastKinds(e, 1); kinds != audit.RequestAdmitted {
		t.Errorf("the log ends with %q beside the request", kinds)
	}
	lock, err := store.LockDeployment(e.Database)
	if !errors.Is(err, store.ErrHeld) {
		t.Errorf("the deployment lock beside the request: %v, want %v", err, store.ErrHeld)
	}
	if err == nil {
		t.Error(lock.Close())
	}
	close(free)
	gatewaytest.WaitFor(t, time.Now().Add(10*time.Second), "the rest of the stop", func() bool {
		lock, err := store.LockDeployment(e.Database)
		if err == nil {
			err = lock.Close()
		}
		return err == nil
	})
	if kinds := lastKinds(e, 1); kinds != audit.RequestForwarded {
		t.Errorf("the log ends with %q after a stop past its bound", kinds)
	}
	gatewaytest.AssertDeploymentFree(t, e.Database)
}
