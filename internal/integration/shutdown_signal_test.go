// Native kill and interrupt: what each leaves in the audit file and what the next start finds.

package integration

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// An abrupt kill is not a graceful stop: it drains nothing and claims
// nothing. Events still queued are absent after the restart, no loss count
// is invented for them, and no record is incomplete, because every write is
// whole.
func TestNativeKillMakesNoDrainClaim(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Fault, "GATEWAY_AUDIT_HOLD="+filepath.Join(e.Dir, "audit-hold"))
	_, held := holdWriter(e)
	ids := append([]string{held}, refuse(e, 20)...)
	e.Stop()
	output := e.Output.String()
	for _, claim := range []string{controller.DrainMessage, `"msg":"stopped"`, "stop incomplete"} {
		if strings.Contains(output, claim) {
			t.Fatalf("a killed process reported %q\n%s", claim, output)
		}
	}
	e.Start(gatewaytest.Binaries.Plain)
	events := e.AuditEvents()
	recorded := rejectedIDs(events)
	for _, id := range ids {
		if recorded[id] != 0 {
			t.Fatalf("request %s recorded after the kill", id)
		}
	}
	if lossOf(t, events) != 0 || gatewaytest.CountKind(events, "audit.recovered") != 0 {
		t.Fatalf("after the kill: loss %d, recovered %d", lossOf(t, events), gatewaytest.CountKind(events, "audit.recovered"))
	}
}

// An interrupt (Ctrl+Break on Windows) stops the gateway through its graceful
// path: the process exits with status 0, every listener closes, the audit file
// ends with a complete record, and the next start serves the same generation
// without finding an incomplete record. Every admission, which waits for its
// durable record, is in the file, and so is every outcome and refusal event,
// queued without acknowledgement, because the stop drains the queue.
func TestInterruptStopsGatewayGracefully(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	e.Interruptible = true
	e.Start(gatewaytest.Binaries.Plain)
	generation := e.Status().Generation
	for range 3 {
		if code, _ := e.Get("/a/x"); code != http.StatusOK {
			t.Fatalf("admitted request: %d", code)
		}
		if code, _ := e.Get("/d"); code != http.StatusForbidden {
			t.Fatalf("denied request: %d", code)
		}
	}

	gatewaytest.Interrupt(t, e.Process)
	if code := e.WaitExit(); code != gatewaytest.ExitStopped {
		t.Fatalf("exit status %d after the interrupt\n%s", code, e.Output)
	}
	if gatewaytest.Dialable(e.DataAddr) || gatewaytest.Dialable(e.Admin) || gatewaytest.Dialable(e.Metrics) {
		t.Fatal("a listener still accepts connections after the gateway exited")
	}
	data, err := os.ReadFile(e.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		t.Fatal("the audit file does not end with a complete record")
	}
	events := e.AuditEvents()
	for kind, want := range map[string]int{audit.RequestAdmitted: 3, audit.RequestForwarded: 3, audit.RequestRejected: 3} {
		if n := gatewaytest.CountKind(events, kind); n != want {
			t.Fatalf("%d %s records in the audit file, want %d", n, kind, want)
		}
	}

	e.Interruptible = false
	e.Start(gatewaytest.Binaries.Plain)
	if s := e.Status(); s.Generation != generation {
		t.Fatalf("generation %s after the restart, want %s", s.Generation, generation)
	}
	events = e.EventsWhen(func(events []map[string]any) bool { return gatewaytest.CountKind(events, "controller.reconciled") >= 2 })
	if gatewaytest.CountKind(events, "controller.reconciled") != 2 || gatewaytest.CountKind(events, "audit.recovered") != 0 {
		t.Fatalf("restart events: %d reconciled, %d recovered", gatewaytest.CountKind(events, "controller.reconciled"), gatewaytest.CountKind(events, "audit.recovered"))
	}
}
