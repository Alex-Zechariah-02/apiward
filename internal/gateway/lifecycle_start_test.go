// Controller start without authority, ownership and start failures.

package gateway

import (
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// A deployment without usable authority, including a stored policy the
// compiler refuses, gives a controller that serves nothing and says why; it
// never serves an earlier or default policy, and never creates a database.
func TestControllerWithoutAuthorityServesNothing(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		prepare func(e *gatewaytest.Env)
		reason  string
	}{
		{"missing database", func(e *gatewaytest.Env) {}, "missing or empty"},
		{"earlier schema version", func(e *gatewaytest.Env) {
			gatewaytest.Seed(e.T, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{Version: store.DatabaseVersion - 1})
		}, "run its migrate command"},
		{"stored revision altered", func(e *gatewaytest.Env) {
			gatewaytest.Seed(e.T, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
			db := gatewaytest.Inspect(e.T, e.Database)
			if _, err := db.Exec(`UPDATE revision SET document = ? WHERE id = 1`, []byte(`{}`)); err != nil {
				e.T.Fatal(err)
			}
			db.Close()
		}, "checksum mismatch"},
		{"stored policy refused by the compiler", func(e *gatewaytest.Env) {
			gatewaytest.Seed(e.T, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
			earlier := []byte(`{"schema_version":1,"profile":"routing-only","upstreams":[{"id":"A","dial":"` + e.A.Addr + `"}],` +
				`"apis":[{"id":"a","upstream":"A"}],` +
				`"operations":[{"id":"read-a","api":"a","method":"GET","target":"/a/*","access":"allow","auth":"required"}]}`)
			db := gatewaytest.Inspect(e.T, e.Database)
			if _, err := db.Exec(`UPDATE revision SET document = ?, checksum = ? WHERE id = 1`, earlier, store.DocumentChecksum(earlier)); err != nil {
				e.T.Fatal(err)
			}
			db.Close()
		}, "SCHEMA_VERSION_UNSUPPORTED"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := gatewaytest.NewEnv(t)
			tc.prepare(e)
			_, before := os.Stat(e.Database)
			c, _ := own(e, controllerConfig(e))
			if g := c.Current(); g != nil {
				t.Fatalf("published %s without usable authority", g.ID())
			}
			if err := c.Start(testAdmin(c)); err != nil {
				t.Fatal(err)
			}
			if health := e.Health(); health != "unavailable" {
				t.Fatalf("health %q", health)
			}
			if reason := e.UnavailableReason(); !strings.Contains(reason, tc.reason) {
				t.Fatalf("recorded reason %q, want %q", reason, tc.reason)
			}
			if err := c.Stop(); err != nil {
				t.Fatal(err)
			}
			assertReleased(t, c, controllerConfig(e))
			if _, after := os.Stat(e.Database); os.IsNotExist(before) != os.IsNotExist(after) {
				t.Fatalf("the database file before the start: %v, after the stop: %v", before, after)
			}
		})
	}
}

// One deployment has one controller: a second one is refused while the first
// holds the database, before it opens the audit log or a listener, and the
// first keeps serving. Once the first stops, the second can take over.
func TestSecondControllerCannotOwnDeployment(t *testing.T) {
	// Serial: counts gateway goroutines across the whole test process.
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	before := goroutines(auditWriter)
	first, _ := own(e, controllerConfig(e))
	if err := first.Start(testAdmin(first)); err != nil {
		t.Fatal(err)
	}
	g := first.Current()
	// The first controller's writer starts on its own goroutine: the count
	// is taken once it runs, so it cannot appear after the baseline.
	gatewaytest.WaitFor(t, time.Now().Add(5*time.Second), "the first audit writer", func() bool { return goroutines(auditWriter) > before })

	second := controllerConfig(e)
	second.AuditLog = filepath.Join(e.Dir, "second-audit.log")
	second.AdminListen = gatewaytest.FreeAddr(t)
	writers := goroutines(auditWriter)
	c, _, err := openController(second, "", slog.New(slog.DiscardHandler))
	if c != nil || !errors.Is(err, store.ErrHeld) {
		t.Fatalf("second controller = %v, %v", c, err)
	}
	if _, err := os.Stat(second.AuditLog); !os.IsNotExist(err) {
		t.Fatalf("the refused controller opened an audit log: %v", err)
	}
	if got := goroutines(auditWriter); got != writers {
		t.Fatalf("%d audit writers, want %d", got, writers)
	}
	if gatewaytest.Dialable(second.AdminListen) {
		t.Fatal("the refused controller opened a listener")
	}
	if first.Current() != g || e.Health() != store.ModeNormal {
		t.Fatal("the first controller changed")
	}

	if err := first.Stop(); err != nil {
		t.Fatal(err)
	}
	takeover, _ := own(e, second)
	if got := takeover.Current(); got == nil || got.ID() != g.ID() {
		t.Fatalf("after takeover %+v, want %s", got, g.ID())
	}
}

// A Start that cannot open the admin listener leaves no listener or server
// goroutine, and Stop still releases the database and audit log.
func TestStartFailureLeavesNoListener(t *testing.T) {
	// Serial: counts gateway goroutines across the whole test process.
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	occupied, err := net.Listen("tcp", e.Admin)
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	writers, servers := goroutines(auditWriter), goroutines(adminServer)

	c, _ := own(e, controllerConfig(e))
	if err := c.Start(testAdmin(c)); err == nil {
		t.Fatal("Start succeeded on an occupied address")
	}
	if got := goroutines(adminServer); got != servers {
		t.Fatalf("%d admin servers, want %d", got, servers)
	}
	if err := c.Stop(); err != nil {
		t.Fatalf("Stop after the failed start: %v", err)
	}
	occupied.Close()
	assertReleased(t, c, controllerConfig(e))
	waitGoroutines(t, auditWriter, writers)
}
