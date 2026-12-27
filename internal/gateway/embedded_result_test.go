// Several calls of Stop see one stop: a short wait decides nothing, and what the
// stop could not do stays its result.

package gateway

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// signedBy opens and starts an embedded gateway whose checkpoints sign signs.
func signedBy(e *gatewaytest.Env, sign audit.Signer) *Embedded {
	e.T.Helper()
	gatewaytest.Seed(e.T, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	settings, err := LoadSettings(e.Config)
	if err != nil {
		e.T.Fatal(err)
	}
	settings.native.controller.AuditSigner = sign
	lib, err := OpenEmbedded(settings, slog.New(slog.DiscardHandler))
	if err != nil {
		e.T.Fatal(err)
	}
	if err := lib.Start(); err != nil {
		e.T.Fatal(err)
	}
	return lib
}

func TestConcurrentStopsShareOneResult(t *testing.T) {
	t.Parallel()
	for name, failure := range map[string]error{"signed": nil, "not signed": errors.New("test: no signature")} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := gatewaytest.NewEnv(t)
			signing, free := make(chan struct{}, 1), make(chan struct{})
			lib := signedBy(e, func([]byte) (string, []byte, error) {
				signing <- struct{}{}
				<-free
				return "key", []byte("signature"), failure
			})
			patient := make(chan error, 2)
			for range cap(patient) {
				go func() { patient <- lib.Stop(context.Background()) }()
			}
			<-signing // the last checkpoint holds the writer
			short, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel()
			if err := lib.Stop(short); !errors.Is(err, ErrIncomplete) || !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("the short wait: %v", err)
			}
			lock, err := store.LockDeployment(e.Database)
			if !errors.Is(err, store.ErrHeld) {
				t.Errorf("the deployment lock after the short wait: %v, want %v", err, store.ErrHeld)
			}
			if err == nil {
				t.Error(lock.Close())
			}
			close(free)
			results := []error{<-patient, <-patient, lib.Stop(short), lib.Stop(t.Context())}
			for i, err := range results {
				if failure == nil && err != nil {
					t.Errorf("result %d: %v, want a clean stop", i, err)
				}
				if failure != nil && !errors.Is(err, ErrIncomplete) {
					t.Errorf("result %d: %v, want %v", i, err, ErrIncomplete)
				}
			}
			if clean := lastKinds(e, 1) == audit.KindClosed; clean != (failure == nil) {
				t.Errorf("the log ends with audit.closed: %t, with the signature's failure %v", clean, failure)
			}
			gatewaytest.AssertDeploymentFree(t, e.Database)
		})
	}
}

// A stop that waits for a call has ended readiness and admission when it answers a
// caller whose own wait is over.
func TestStopWithdrawsReadinessAtOnce(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	lib := openEmbedded(e)
	if err := lib.Start(); err != nil {
		t.Fatal(err)
	}
	if !lib.calls.enter() {
		t.Fatal("a call before the stop was refused")
	}
	defer lib.calls.leave()
	over, cancel := context.WithCancel(t.Context())
	cancel()
	if err := lib.Stop(over); !errors.Is(err, ErrIncomplete) {
		t.Errorf("the stop beside a call: %v", err)
	}
	if got := status(t, e.Metrics, "/readyz"); got != http.StatusServiceUnavailable || lib.deployment.controller.Current() != nil {
		t.Errorf("after the answer: /readyz %d, a published policy: %t", got, lib.deployment.controller.Current() != nil)
	}
}

// The stop begins while a Start is under way: the Start is refused as stopped, not
// as a listener that failed, and leaves none bound.
func TestStartRefusedByABegunStop(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	lib := openEmbedded(e)
	lib.deployment.controller.BeginStop()
	if err := lib.Start(); !errors.Is(err, ErrStopped) || errors.Is(err, ErrListen) {
		t.Errorf("a start under way when the stop began: %v, want %v", err, ErrStopped)
	}
	if gatewaytest.Dialable(e.Metrics) {
		t.Error("the refused start left the metrics listener open")
	}
}
