// Native stop drains queued audit events.

package integration

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
)

// draining waits for the drain to start and returns the records it says are
// pending.
func draining(e *gatewaytest.Env) int {
	e.T.Helper()
	gatewaytest.WaitFor(e.T, time.Now().Add(30*time.Second), "the audit drain", func() bool { return e.Output.Logged(controller.DrainMessage) != nil })
	pending, ok := e.Output.Logged(controller.DrainMessage)["pending"].(float64)
	if !ok {
		e.T.Fatalf("the drain names no pending count:\n%s", e.Output)
	}
	return int(pending)
}

// n stays within the 60/min address budget so every refusal is recorded in full.
func refuse(e *gatewaytest.Env, n int) []string {
	e.T.Helper()
	ids := make([]string, 0, n)
	for range n {
		resp, body := e.Exchange(http.MethodGet, "/nothing", "", "")
		_, id := gatewaytest.RequestID(resp, body)
		if resp.StatusCode != http.StatusNotFound || id == "" {
			e.T.Fatalf("unrouted request: %d %s", resp.StatusCode, body)
		}
		ids = append(ids, id)
	}
	return ids
}

func refuseValidation(e *gatewaytest.Env, n int) []string {
	e.T.Helper()
	ids := make([]string, 0, n)
	for range n {
		resp, body := e.Exchange(http.MethodPost, "/a/item", "application/json", "[]")
		_, id := gatewaytest.RequestID(resp, body)
		if resp.StatusCode != http.StatusBadRequest || id == "" {
			e.T.Fatalf("validation refusal: %d %s", resp.StatusCode, body)
		}
		ids = append(ids, id)
	}
	return ids
}

// holdWriter makes the gateway's writer hold before its next write and
// returns the hold file and the identity of the refusal whose event the
// writer then holds.
func holdWriter(e *gatewaytest.Env) (string, string) {
	e.T.Helper()
	// Every startup record (controller.reconciled, gateway.started, any
	// gateway.weakened, verification key, and assertion key last) must be
	// written before the hold file appears, or the held batch can trap
	// queued startup records and inflate the pending count at drain.
	e.EventsWhen(func(events []map[string]any) bool {
		if gatewaytest.CountKind(events, "controller.reconciled") == 0 {
			return false
		}
		for _, ev := range events {
			if ev["kind"] == "gateway.key" && ev["reason"] == "assertion" {
				return true
			}
		}
		return false
	})
	hold := filepath.Join(e.Dir, "audit-hold")
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		e.T.Fatal(err)
	}
	held := refuse(e, 1)[0]
	gatewaytest.WaitFor(e.T, time.Now().Add(10*time.Second), hold+".held", func() bool {
		_, err := os.Stat(hold + ".held")
		return err == nil
	})
	return hold, held
}

func rejectedIDs(events []map[string]any) map[string]int {
	ids := map[string]int{}
	for _, ev := range events {
		if id, ok := ev["request_id"].(string); ev["kind"] == audit.RequestRejected && ok {
			ids[id]++
		}
	}
	return ids
}

// unaccounted checks that each refusal a client received is recorded once, or
// counted in the ingress summary: a client address has a budget of recorded
// policy refusals a minute, and the rest are only counted. It describes the
// failure, or returns "".
func unaccounted(t testing.TB, events []map[string]any, ids []string) string {
	recorded := rejectedIDs(events)
	unrecorded := 0
	for _, id := range ids {
		switch recorded[id] {
		case 0:
			unrecorded++
		case 1:
		default:
			return fmt.Sprintf("refusal %s recorded %d times", id, recorded[id])
		}
	}
	if counted := gatewaytest.SummaryRefusals(t, events); unrecorded > counted {
		return fmt.Sprintf("%d refusals neither recorded nor counted (%d counted)", unrecorded-counted, counted)
	}
	return ""
}

// The native process, stopped by a real Ctrl+Break, writes every event it
// accepted before the stop, also when they wait behind a writer held until
// the drain has begun: the process exits with status 0, and the reopened audit
// file holds each of them once. Events refused because the queue had no room
// for them are counted in the file, exactly. The next start finds a complete file.
func TestNativeStopDrainsQueuedEvents(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		queued int
		lost   int
	}{
		{"events behind a held writer", 300, 0},
		// The held event keeps its place too.
		{"more events than refusals may queue", audit.RecordRoom(audit.QueueSize(pipeline.DefaultInFlight)) + 10, 11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := gatewaytest.NewEnv(t)
			gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
			e.Interruptible = true
			e.Start(gatewaytest.Binaries.Fault, "GATEWAY_AUDIT_HOLD="+filepath.Join(e.Dir, "audit-hold"))
			hold, held := holdWriter(e)
			ids := append([]string{held}, refuseValidation(e, tc.queued)...)

			gatewaytest.Interrupt(t, e.Process)
			pending := draining(e)
			if err := os.Remove(hold); err != nil {
				t.Fatal(err)
			}
			if code := e.WaitExit(); code != gatewaytest.ExitStopped {
				t.Fatalf("exit status %d\n%s", code, e.Output)
			}
			if code := e.WaitExit(); code != gatewaytest.ExitStopped {
				t.Fatalf("second wait: exit status %d\n%s", code, e.Output)
			}
			if !strings.Contains(e.Output.String(), `"msg":"stopped"`) || strings.Contains(e.Output.String(), "stop incomplete") {
				t.Fatalf("stop not reported complete\n%s", e.Output)
			}

			events := e.AuditEvents()
			// The held event and every queued one are pending when the drain
			// begins; nothing was written since the writer was held.
			if want := len(ids) - tc.lost; pending != want {
				t.Fatalf("pending %d at the drain, want %d; kinds from the held event on: %v", pending, want, kindsFrom(events, held))
			}
			recorded := rejectedIDs(events)
			for i, id := range ids {
				want := 1
				if i >= len(ids)-tc.lost {
					want = 0 // refused: no room left for refusals
				}
				if recorded[id] != want {
					t.Fatalf("request %d (%s) recorded %d times, want %d", i, id, recorded[id], want)
				}
			}
			if loss := lossOf(t, events); loss != tc.lost {
				t.Fatalf("loss counted %d, want %d", loss, tc.lost)
			}

			e.Interruptible = false
			e.Start(gatewaytest.Binaries.Plain)
			if n := gatewaytest.CountKind(e.AuditEvents(), "audit.recovered"); n != 0 {
				t.Fatalf("%d incomplete records found after the graceful stop", n)
			}
		})
	}
}

// A drain that cannot finish within its bound, because the writer stays
// blocked, ends the process with status 3 and says how many accepted events
// are not confirmed written; it never reports a completed stop, and those
// events are not in the file.
func TestNativeStopReportsIncompleteDrain(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	e.Interruptible = true
	e.Start(gatewaytest.Binaries.Fault, "GATEWAY_AUDIT_HOLD="+filepath.Join(e.Dir, "audit-hold"))
	_, held := holdWriter(e)
	ids := append([]string{held}, refuse(e, 50)...)

	gatewaytest.Interrupt(t, e.Process)
	draining(e)
	started := time.Now()
	if code := e.WaitExit(); code != gatewaytest.ExitIncomplete {
		t.Fatalf("exit status %d\n%s", code, e.Output)
	}
	if elapsed := time.Since(started); elapsed < audit.AuditDrainWait-500*time.Millisecond || elapsed > audit.AuditDrainWait+5*time.Second {
		t.Fatalf("exited %s after the drain began, want about %s", elapsed, audit.AuditDrainWait)
	}
	output := e.Output.String()
	if !strings.Contains(output, `"msg":"stop incomplete"`) || !strings.Contains(output, fmt.Sprintf("%d accepted events", len(ids))) || strings.Contains(output, `"msg":"stopped"`) {
		t.Fatalf("incomplete stop not reported\n%s", output)
	}
	recorded := rejectedIDs(e.AuditEvents())
	for _, id := range ids {
		if recorded[id] != 0 {
			t.Fatalf("request %s recorded although the writer never wrote it", id)
		}
	}
}

// A writer that fails, in its sync or in every write, leaves accepted events
// unwritten: the replacement file fails too, so the log stays unavailable,
// the stop exits with status 3 and says so, and no credential reaches the
// output.
func TestNativeStopReportsAuditFailure(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{"audit-sync", "audit-full"} {
		t.Run(fault, func(t *testing.T) {
			e := gatewaytest.NewEnv(t)
			gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
			e.Interruptible = true
			e.Start(gatewaytest.Binaries.Fault, "GATEWAY_FAULT="+fault)
			gatewaytest.WaitFor(t, time.Now().Add(10*time.Second), "the audit failure", func() bool {
				out := e.Output.String()
				return strings.Contains(out, "audit file failed") || strings.Contains(out, "audit log has no space")
			})
			token := gatewaytest.Issuer.TokenFor(t, "alice")
			if code, _ := e.Get("/a/x", "Authorization", "Bearer "+token); code != http.StatusServiceUnavailable {
				t.Fatalf("admission with the failed audit log: %d", code)
			}
			refuse(e, 3)
			e.AssertReceipts(0, 0, 0)
			gatewaytest.Interrupt(t, e.Process)
			if code := e.WaitExit(); code != gatewaytest.ExitIncomplete {
				t.Fatalf("exit status %d\n%s", code, e.Output)
			}
			output := e.Output.String()
			if !strings.Contains(output, `"msg":"stop incomplete"`) || !strings.Contains(output, "audit log incomplete") || strings.Contains(output, `"msg":"stopped"`) {
				t.Fatalf("failed audit log not reported\n%s", output)
			}
			if strings.Contains(output, token[:40]) || strings.Contains(output, "Bearer") {
				t.Fatal("the output holds the token or a bearer credential")
			}
		})
	}
}

// With a stop delay, readiness is refused as soon as the stop begins while
// the data plane still answers, so a load balancer can stop sending requests
// before the listeners close; the stop then completes.
func TestNativeStopDelayRefusesReadiness(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	settings := e.NativeSettings()
	gatewaytest.Section(settings, "gateway")["shutdown_delay"] = "3s"
	e.WriteNative(settings)
	e.Interruptible = true
	e.Start(gatewaytest.Binaries.Plain)
	ready := func() int {
		reply, err := (&http.Client{Timeout: 10 * time.Second}).Get("http://" + e.Metrics + "/readyz")
		if err != nil {
			return 0
		}
		if err := reply.Body.Close(); err != nil {
			t.Fatal(err)
		}
		return reply.StatusCode
	}
	if code := ready(); code != http.StatusOK {
		t.Fatalf("readiness before the stop: %d", code)
	}
	gatewaytest.Interrupt(t, e.Process)
	gatewaytest.WaitFor(t, time.Now().Add(2*time.Second), "readiness to be refused", func() bool { return ready() == http.StatusServiceUnavailable })
	if code, _ := e.Get("/d"); code != http.StatusForbidden {
		t.Fatalf("data plane during the delay: %d, want the policy's 403", code)
	}
	if code := e.WaitExit(); code != gatewaytest.ExitStopped {
		t.Fatalf("exit status %d\n%s", code, e.Output)
	}
}
