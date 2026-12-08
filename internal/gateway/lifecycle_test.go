// Application-owned controller helpers, ownership and configuration refusals.

package gateway

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/admin"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/issuertest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// These tests own the controller in the test process, as the gateway
// application does, without a gateway process. They check
// what each lifecycle step leaves behind through the deployment itself: its
// admin listener, database lock, audit file, timers and goroutines.

// controllerConfig is the configuration of e's deployment.
func controllerConfig(e *gatewaytest.Env) controller.Config {
	return controller.Config{
		Database:    e.Database,
		AuditLog:    e.AuditLog,
		AdminListen: e.Admin,
		JWT:         gatewaytest.TestTrust(issuertest.Name, issuertest.Audience, e.PublicKey),
	}
}

// own creates a controller for cfg in the test process and stops it when the
// test ends.
func own(e *gatewaytest.Env, cfg controller.Config) (*controller.Controller, *gatewaytest.LogBuffer) {
	e.T.Helper()
	logs := &gatewaytest.LogBuffer{}
	c, _, err := openController(cfg, "", slog.New(slog.NewJSONHandler(logs, nil)))
	if err != nil {
		e.T.Fatalf("openController: %v", err)
	}
	e.T.Cleanup(func() { c.Stop() })
	return c, logs
}

// testAdmin returns the Admin API handler of c with its own rate counters and
// no dashboard files.
func testAdmin(c *controller.Controller) http.Handler {
	return admin.New(admin.Deps{Control: c, Limiter: pipeline.NewLimiter(policy.DefaultRateCounters), Logger: slog.New(slog.DiscardHandler)}).Handler()
}

// Stack frames of the goroutines a controller starts.
const (
	auditWriter = "audit.(*AuditLog).run("
	adminServer = "controller.(*Controller).startAdmin."
)

// goroutines counts the goroutines whose stack holds frame.
func goroutines(frame string) int {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	count := 0
	for stack := range strings.SplitSeq(string(buf), "\n\n") {
		if strings.Contains(stack, frame) {
			count++
		}
	}
	return count
}

// waitGoroutines waits until at most want goroutines hold frame. A goroutine
// told to stop may still be returning when the call that stopped it returns.
func waitGoroutines(t *testing.T, frame string, want int) {
	t.Helper()
	gatewaytest.WaitFor(t, time.Now().Add(5*time.Second), fmt.Sprintf("at most %d goroutines in %s", want, frame), func() bool {
		return goroutines(frame) <= want
	})
}

// assertReleased fails unless the stopped controller c holds nothing of its
// deployment: no admin listener or open audit file, and the database lock is
// free for another owner. That Stop closes the database is a controller test.
func assertReleased(t *testing.T, c *controller.Controller, cfg controller.Config) {
	t.Helper()
	if gatewaytest.Dialable(cfg.AdminListen) {
		t.Fatal("the admin listener is still open")
	}
	if c.Audit().OpenErr() == nil && !c.Audit().Closed() {
		t.Fatal("the audit file is still open")
	}
	if _, err := os.Stat(cfg.Database); err == nil {
		st, err := store.OpenStore(t.Context(), cfg.Database)
		if err != nil && !errors.Is(err, store.ErrUnavailable) {
			t.Fatalf("the database lock is still held: %v", err)
		}
		if st != nil {
			st.Close()
		}
	}
}

// An application owns the controller: the policy is published before any
// listener opens, Start serves the Admin API once, and Stop releases
// everything, once, however often it is called.
func TestControllerOwnedByApplication(t *testing.T) {
	// Serial: counts gateway goroutines across the whole test process.
	e := gatewaytest.NewEnv(t)
	document := e.ProtectedPolicy()
	gatewaytest.Seed(t, e.Database, document, gatewaytest.SeedOptions{})
	writers, servers := goroutines(auditWriter), goroutines(adminServer)

	c, logs := own(e, controllerConfig(e))
	want, err := compile.Compile(document, 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	g := c.Current()
	if g == nil || g.ID() != want.ID() || g.Revision() != 1 {
		t.Fatalf("published %+v, want the canonical compilation of revision 1 (%s)", g, want.ID())
	}
	if gatewaytest.Dialable(e.Admin) {
		t.Fatal("the admin listener is open before Start")
	}
	if got := goroutines(auditWriter); got != writers+1 {
		t.Fatalf("%d audit writers, want %d", got, writers+1)
	}

	if err := c.Start(testAdmin(c)); err != nil {
		t.Fatal(err)
	}
	if health := e.Health(); health != store.ModeNormal {
		t.Fatalf("health %q", health)
	}
	if s := e.Status(); s.State != store.ModeNormal || s.Generation != g.ID() || s.Confirmed != 1 {
		t.Fatalf("status %+v", s)
	}
	if err := c.Start(testAdmin(c)); err == nil || !errors.Is(err, controller.ErrStarted) {
		t.Fatalf("second Start: %v", err)
	}
	if got := goroutines(adminServer); got != servers+1 {
		t.Fatalf("%d admin servers, want %d", got, servers+1)
	}

	if err := c.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := c.Stop(); err != nil {
		t.Fatalf("repeated Stop: %v", err)
	}
	if err := c.Start(testAdmin(c)); err == nil || !errors.Is(err, controller.ErrStopped) {
		t.Fatalf("Start after Stop: %v", err)
	}
	if c.Current() != nil {
		t.Fatal("a stopped controller still publishes a generation")
	}
	assertReleased(t, c, controllerConfig(e))
	waitGoroutines(t, auditWriter, writers)
	waitGoroutines(t, adminServer, servers)
	if strings.Contains(logs.String(), `"level":"ERROR"`) {
		t.Fatalf("errors logged:\n%s", logs)
	}

	// Another owner of the deployment serves the same committed authority.
	again, _ := own(e, controllerConfig(e))
	if g2 := again.Current(); g2 == nil || g2.ID() != g.ID() {
		t.Fatalf("after restart %+v, want %s", g2, g.ID())
	}
	reconciled := func(events []map[string]any) bool { return gatewaytest.CountKind(events, "controller.reconciled") == 2 }
	if n := gatewaytest.CountKind(e.EventsWhen(reconciled), "controller.reconciled"); n != 2 {
		t.Fatalf("%d reconciliation events, want 2", n)
	}
}

// Invalid configuration is refused before anything of the deployment is
// opened: no audit file is created, no database lock taken, no listener or
// goroutine started.
func TestControllerRefusesInvalidConfiguration(t *testing.T) {
	// Serial: counts gateway goroutines across the whole test process.
	privateKey := filepath.Join(t.TempDir(), "private.pem")
	der, err := x509.MarshalPKCS8PrivateKey(issuertest.New(2048).Key())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privateKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		change func(e *gatewaytest.Env, cfg *controller.Config, ui *string)
		cause  string
	}{
		{"no database", func(e *gatewaytest.Env, cfg *controller.Config, ui *string) { cfg.Database = "" }, "database, audit_log and admin_listen are required"},
		{"no audit log", func(e *gatewaytest.Env, cfg *controller.Config, ui *string) { cfg.AuditLog = "" }, "database, audit_log and admin_listen are required"},
		{"no admin listener", func(e *gatewaytest.Env, cfg *controller.Config, ui *string) { cfg.AdminListen = "" }, "database, audit_log and admin_listen are required"},
		{"wildcard admin listener", func(e *gatewaytest.Env, cfg *controller.Config, ui *string) {
			cfg.AdminListen = "0.0.0.0:" + gatewaytest.Port(e.Admin)
		}, "loopback"},
		{"host name admin listener", func(e *gatewaytest.Env, cfg *controller.Config, ui *string) {
			cfg.AdminListen = "localhost:" + gatewaytest.Port(e.Admin)
		}, "loopback"},
		{"admin listener without a port", func(e *gatewaytest.Env, cfg *controller.Config, ui *string) { cfg.AdminListen = "127.0.0.1:0" }, "loopback"},
		{"no trust configuration", func(e *gatewaytest.Env, cfg *controller.Config, ui *string) { cfg.JWT = pipeline.TrustConfig{} }, "jwt: issuer and audience"},
		{"missing key file", func(e *gatewaytest.Env, cfg *controller.Config, ui *string) {
			cfg.JWT.Keys[0].PublicKeyFile = filepath.Join(e.Dir, "absent.pem")
		}, "jwt: reading public key"},
		{"private key given as the key", func(e *gatewaytest.Env, cfg *controller.Config, ui *string) {
			cfg.JWT.Keys[0].PublicKeyFile = privateKey
		}, "exactly one PEM PUBLIC KEY block"},
		{"audit file size below the bound", func(e *gatewaytest.Env, cfg *controller.Config, ui *string) { cfg.AuditMaxBytes = 1024 }, "audit_max_bytes must be"},
		{"negative audit file size", func(e *gatewaytest.Env, cfg *controller.Config, ui *string) { cfg.AuditMaxBytes = -1 }, "audit_max_bytes must be"},
		{"one audit file", func(e *gatewaytest.Env, cfg *controller.Config, ui *string) { cfg.AuditMaxFiles = 1 }, "audit_max_files must be"},
		{"idle timeout too short", func(e *gatewaytest.Env, cfg *controller.Config, ui *string) {
			cfg.AdminIdleTimeout = 500 * time.Millisecond
		}, "admin_idle_timeout"},
		{"session lifetime too long", func(e *gatewaytest.Env, cfg *controller.Config, ui *string) {
			cfg.AdminSessionLifetime = 25 * time.Hour
		}, "admin_session_lifetime"},
		{"dashboard directory without index.html", func(e *gatewaytest.Env, cfg *controller.Config, ui *string) { *ui = t.TempDir() }, "admin_ui"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := gatewaytest.NewEnv(t)
			gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
			cfg := controllerConfig(e)
			ui := ""
			tc.change(e, &cfg, &ui)
			writers := goroutines(auditWriter)
			c, _, err := openController(cfg, ui, slog.New(slog.DiscardHandler))
			if c != nil || err == nil || !strings.Contains(err.Error(), tc.cause) {
				t.Fatalf("openController = %v, %v; want an error with %q", c, err, tc.cause)
			}
			if issuertest.Discloses(err.Error(), der) {
				t.Fatalf("the error discloses key material: %v", err)
			}
			if _, err := os.Stat(e.AuditLog); !os.IsNotExist(err) {
				t.Fatalf("an audit file was created: %v", err)
			}
			if got := goroutines(auditWriter); got != writers {
				t.Fatalf("%d audit writers, want %d", got, writers)
			}
			if gatewaytest.Dialable(e.Admin) {
				t.Fatal("a listener is open")
			}
			st, err := store.OpenStore(t.Context(), e.Database)
			if err != nil {
				t.Fatalf("the database is held: %v", err)
			}
			st.Close()
		})
	}

	t.Run("no logger", func(t *testing.T) {
		e := gatewaytest.NewEnv(t)
		gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
		if c, _, err := openController(controllerConfig(e), "", nil); c != nil || err == nil {
			t.Fatalf("openController without a logger = %v, %v", c, err)
		}
		if _, err := os.Stat(e.AuditLog); !os.IsNotExist(err) {
			t.Fatalf("an audit file was created: %v", err)
		}
	})
}
