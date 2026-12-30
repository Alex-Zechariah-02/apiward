// A start beside a security log that is slow, missing or refused: the listeners do not
// wait for it, and a refusal ends the run command but not an embedded gateway.

package gateway

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// loaded is the configuration of a seeded deployment whose log is at path.
func loaded(t *testing.T, path string) (*gatewaytest.Env, nativeConfig) {
	t.Helper()
	e := gatewaytest.NewEnv(t)
	if path != "" {
		e.AuditLog = filepath.Join(e.Dir, path)
		e.WriteConfig(gatewaytest.ConfigOptions{})
	}
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	settings, err := LoadSettings(e.Config)
	if err != nil {
		t.Fatal(err)
	}
	return e, *settings.native
}

// refuseLater puts a folder with a later version's log in the place of the missing one.
func refuseLater(t *testing.T, e *gatewaytest.Env) {
	t.Helper()
	folder := filepath.Join(e.Dir, "newer")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "audit.log"), []byte("{\"schema\":11}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(folder, filepath.Dir(e.AuditLog)); err != nil {
		t.Fatal(err)
	}
}

func TestStartupRecordsWaitForNoListener(t *testing.T) {
	t.Parallel()
	const limit = 3 * time.Second // of the wait for the log
	logger := slog.New(slog.DiscardHandler)
	for name, open := range map[string]func(*testing.T, nativeConfig) (*deployment, func() error, error){
		"embedded": func(t *testing.T, cfg nativeConfig) (*deployment, func() error, error) {
			lib, err := OpenEmbedded(Settings{native: &cfg}, logger)
			if err != nil {
				return nil, nil, err
			}
			t.Cleanup(func() {
				if err := lib.Stop(context.Background()); err != nil {
					t.Errorf("stop: %v", err)
				}
			})
			return lib.deployment, lib.Start, nil
		},
		"native": func(t *testing.T, cfg nativeConfig) (*deployment, func() error, error) {
			d, err := openDeployment(cfg, logger)
			var g *nativeGateway
			t.Cleanup(func() { // after the log goes on
				if g == nil {
					return
				}
				if err := g.stop(); err != nil {
					t.Errorf("stop: %v", err)
				}
			})
			return d, func() (err error) {
				g, err = serveDeployment(d, logger)
				return err
			}, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, cfg := loaded(t, "")
			var armed atomic.Bool
			signing, resume := make(chan struct{}), make(chan struct{})
			block := sync.OnceFunc(func() {
				close(signing)
				<-resume
			})
			cfg.controller.AuditTimeout, cfg.controller.AuditMaxBytes = limit, 4*controller.MinAuditBytes
			cfg.controller.AuditSigner = func([]byte) (string, []byte, error) {
				if armed.Load() {
					block()
				}
				return "key", []byte("signature"), nil
			}
			d, start, err := open(t, cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(sync.OnceFunc(func() { close(resume) }))
			// The records of the start do not fit in what is left of the active file. So
			// their write rotates it, which asks for a signature.
			room := 2 * int64(controller.MinAuditBytes)
			log := d.controller.Audit()
			for used, size, _, _ := log.Usage(); size-used > room; used, size, _, _ = log.Usage() {
				if err := log.Commit(t.Context(), audit.Event{Kind: audit.RequestRejected, Path: strings.Repeat("a", audit.MaxLoggedPath)}); err != nil {
					t.Fatal(err)
				}
			}
			d.config.source.path = strings.Repeat("a", int(room))
			armed.Store(true)
			began, started := time.Now(), make(chan error, 1)
			go func() { started <- start() }()
			select {
			case <-signing:
			case err := <-started:
				t.Fatalf("the start ended with %v and its records unwritten", err)
			}
			if got := status(t, d.config.metricsListen, "/livez"); got != http.StatusOK {
				t.Errorf("/livez beside a log that hangs: %d", got)
			}
			if got := status(t, d.config.metricsListen, "/readyz"); got != http.StatusServiceUnavailable {
				t.Errorf("/readyz beside a log that hangs: %d", got)
			}
			// A listener that waits too is asked before it serves, and answers after the limit.
			if took := time.Since(began); took >= limit {
				t.Errorf("the listeners answered after %v, want less than the %v that the start waits", took, limit)
			}
			select {
			case err := <-started:
				if waited := time.Since(began); err != nil || waited < limit {
					t.Errorf("the start ended with %v after %v, want no error after %v", err, waited, limit)
				}
			case <-time.After(10 * limit):
				t.Error("the start waits for the log without an end")
			}
		})
	}
}

func TestStopEndsTheWaitForTheRecords(t *testing.T) {
	t.Parallel()
	_, cfg := loaded(t, "")
	cfg.controller.AuditTimeout = controller.MaxAuditWait
	d, err := openDeployment(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	d.saved = make(chan struct{}) // of a log that hangs
	waited := make(chan struct{})
	go func() {
		d.awaitRecords()
		close(waited)
	}()
	if err := d.controller.Stop(); err != nil {
		t.Error(err)
	}
	select {
	case <-waited:
	case <-time.After(requestTimeout):
		t.Error("the start still waits for the log")
	}
}

// A log without its folder delays no start. An embedded gateway also stays up once the
// log is refused, since only its host program can end the process.
func TestEmbeddedStartsWithoutItsLog(t *testing.T) {
	t.Parallel()
	e, cfg := loaded(t, filepath.Join("logs", "audit.log"))
	cfg.controller.AuditTimeout = controller.MaxAuditWait
	lib, err := OpenEmbedded(Settings{native: &cfg}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := lib.Stop(context.Background()); !slices.Equal(kinds(err), []error{ErrIncomplete}) || !errors.As(err, new(*audit.SchemaError)) {
			t.Errorf("stop: %v, want an incomplete stop that names the schema", err)
		}
	})
	started := make(chan error, 1)
	go func() { started <- lib.Start() }()
	select {
	case err := <-started:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(controller.MaxAuditWait / 2):
		t.Fatal("the start waits for a log that is not open")
	}
	refused := func(when string) {
		t.Helper()
		w := httptest.NewRecorder()
		lib.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/a/x", nil))
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "gateway_unavailable") || e.A.Count() != 0 {
			t.Errorf("%s: %d %s, %d forwarded", when, w.Code, w.Body, e.A.Count())
		}
		if got := status(t, e.Metrics, "/livez"); got != http.StatusOK {
			t.Errorf("%s: /livez %d", when, got)
		}
	}
	refused("without the log")
	refuseLater(t, e)
	select {
	case <-lib.deployment.controller.Audit().Refused():
	case <-time.After(requestTimeout):
		t.Fatal("no attempt met the later version's log")
	}
	refused("with a refused log")
}

// The refusal ends the run also while nobody reads stderr.
func TestRefusedLogEndsTheRun(t *testing.T) {
	t.Parallel()
	e, cfg := loaded(t, filepath.Join("logs", "audit.log"))
	stderr := make(unread)
	defer close(stderr)
	output := newDiagnostics(stderr)
	g, err := startNative(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	status := make(chan int, 1)
	go func() { status <- g.serve(nil, nil, output, slog.New(slog.NewJSONHandler(output, nil))) }()
	refuseLater(t, e)
	select {
	case got := <-status:
		if got != exitFailed {
			t.Errorf("exit status %d, want %d", got, exitFailed)
		}
	case <-time.After(requestTimeout):
		t.Fatal("the gateway runs on with a refused log")
	}
}
