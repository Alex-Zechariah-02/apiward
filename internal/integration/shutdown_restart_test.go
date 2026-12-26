// Native stop under load and restart.

package integration

import (
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// A stop during traffic on kept connections, with administrative changes in
// flight and controller timers armed, still records every request it took:
// each upstream receipt has its admission and outcome records, each refusal a
// client received has its record, and nothing is recorded twice. The process
// exits with status 0.
func TestNativeStopUnderLoad(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	provisional := e.ProtectedPolicy()
	provisional.Roles = append(provisional.Roles, policy.Role{ID: "TRIAL"})
	provisional.Permits = append(provisional.Permits, policy.Permit{Role: "TRIAL", Operation: "read-a"})
	base := e.ProtectedPolicy()
	gatewaytest.Seed(t, e.Database, base, gatewaytest.SeedOptions{Provisional: &provisional, Deadline: time.Now().Add(time.Hour)})
	e.Interruptible = true
	e.Start(gatewaytest.Binaries.Plain)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)

	var mu sync.Mutex
	var refusals []string
	var interrupted atomic.Bool
	var premature, unnamed atomic.Int64
	stopped := make(chan struct{})
	var wg sync.WaitGroup
	stop := sync.OnceFunc(func() {
		close(stopped)
		wg.Wait()
	})
	t.Cleanup(stop)
	for c := range 8 {
		wg.Go(func() {
			client := &http.Client{Timeout: 10 * time.Second}
			token := gatewaytest.Issuer.TokenFor(t, "alice")
			for i := 0; ; i++ {
				select {
				case <-stopped:
					return
				default:
				}
				path := "/a/x"
				if (c+i)%3 == 0 {
					path = "/d"
				}
				req, err := http.NewRequest(http.MethodGet, "http://"+e.DataAddr+path, http.NoBody)
				if err != nil {
					t.Errorf("new request %s: %v", path, err)
					return
				}
				req.Header.Set("Authorization", "Bearer "+token)
				resp, err := client.Do(req)
				if err != nil {
					if !interrupted.Load() {
						premature.Add(1)
					}
					select {
					case <-stopped:
						return
					case <-time.After(time.Millisecond):
					}
					continue
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					if !interrupted.Load() {
						premature.Add(1)
					}
					continue
				}
				if status, id := gatewaytest.RequestID(gatewaytest.Reply{StatusCode: resp.StatusCode}, string(body)); id == "" {
					// Only an answer of the upstream names no request.
					if status != http.StatusOK {
						unnamed.Add(1)
					}
				} else {
					mu.Lock()
					refusals = append(refusals, id)
					mu.Unlock()
				}
			}
		})
	}
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stopped:
				return
			default:
			}
			if code, _, _ := e.AdminSend(http.MethodGet, "/admin/status", "", harness.Headers(e)...); code == 0 {
				if !interrupted.Load() {
					premature.Add(1)
				}
				select {
				case <-stopped:
					return
				case <-time.After(time.Millisecond):
				}
				continue
			}
			// A mutation that is refused: the request names another
			// provisional revision.
			e.AdminSend(http.MethodPost, "/admin/provisional/rollback", `{"revision":3}`, append(harness.Headers(e),
				"If-Match", `"r1"`, "Idempotency-Key", fmt.Sprintf("load-mismatch-%08d", i))...)
		}
	})
	gatewaytest.WaitFor(t, time.Now().Add(20*time.Second), "traffic", func() bool { return e.A.Count() >= 200 })
	interrupted.Store(true)
	gatewaytest.Interrupt(t, e.Process)
	code := e.WaitExit()
	stop()
	if code != gatewaytest.ExitStopped {
		t.Fatalf("exit status %d\n%s", code, e.Output)
	} else if premature.Load() != 0 {
		t.Fatalf("%d request errors before the interrupt", premature.Load())
	}
	if unnamed.Load() != 0 || len(refusals) == 0 {
		t.Fatalf("%d refusals without a request_id, %d with one", unnamed.Load(), len(refusals))
	}
	events := e.AuditEvents()
	admitted, forwarded := map[string]int{}, map[string]int{}
	for _, ev := range events {
		switch ev["kind"] {
		case audit.RequestAdmitted:
			id, ok := ev["request_id"].(string)
			if !ok {
				t.Fatalf("request.admitted without request_id: %v", ev)
			}
			admitted[id]++
		case audit.RequestForwarded:
			id, ok := ev["request_id"].(string)
			if !ok {
				t.Fatalf("request.forwarded without request_id: %v", ev)
			}
			forwarded[id]++
		}
	}
	for _, r := range e.A.Receipts() {
		if admitted[r.RequestID] != 1 || forwarded[r.RequestID] != 1 {
			t.Fatalf("receipt %s: %d admission and %d outcome records", r.RequestID, admitted[r.RequestID], forwarded[r.RequestID])
		}
	}
	if lost := unaccounted(t, events, refusals); lost != "" {
		t.Fatal(lost)
	}
	if lossOf(t, events) != 0 {
		t.Fatalf("loss counted %d", lossOf(t, events))
	}
	t.Logf("%d forwarded, %d refusals received, %d records; exit %d", e.A.Count(), len(refusals), len(events), code)
}

// A graceful stop leaves the authority coherent for the next start: a
// provisional base and an override whose times pass while the gateway is
// stopped end exactly once at the restart, and are never served again; every
// committed transition is audited; the audit files, rotated many times,
// hold complete records only.
func TestNativeRestartAfterGracefulStop(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	clock := filepath.Join(e.Dir, "wall-offset")
	setup := time.Now()
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	settings := e.NativeSettings()
	gatewaytest.Section(settings, "gateway")["audit_max_bytes"] = controller.MinAuditBytes
	gatewaytest.Section(settings, "gateway")["audit_max_files"] = controller.MaxAuditFiles
	e.WriteNative(settings)
	e.Interruptible = true
	e.Start(gatewaytest.Binaries.Fault, "GATEWAY_WALL_OFFSET="+clock)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)

	refuse(e, 20)
	lifetime := int64(2*time.Since(setup)/time.Second) + 5
	override := e.MustOverride(harness, gatewaytest.OperationContainment("read-b", lifetime), `"r1"`, "restart-override-create")
	candidate := e.ProtectedPolicy()
	candidate.Roles = append(candidate.Roles, policy.Role{ID: "TRIAL"})
	candidate.Permits = append(candidate.Permits, policy.Permit{Role: "TRIAL", Operation: "read-a"})
	_, activated := e.ProvisionalFrom(harness, candidate, 1, lifetime, "restart-cpa")
	if code, _ := e.Get("/a/x", gatewaytest.Bearer(t, "carol")...); code != http.StatusOK {
		t.Fatalf("carol under the provisional base: %d", code)
	}

	gatewaytest.Interrupt(t, e.Process)
	if code := e.WaitExit(); code != gatewaytest.ExitStopped {
		t.Fatalf("exit status %d\n%s", code, e.Output)
	}
	setOffset(t, clock, time.Until(activated.Deadline.Add(500*time.Millisecond)))
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE id LIKE 'auto-%'`); n != 0 {
		t.Fatalf("%d automatic transitions by the stopped gateway", n)
	}

	e.Start(gatewaytest.Binaries.Fault, "GATEWAY_WALL_OFFSET="+clock)
	s := e.Status()
	if s.Revision != 1 || s.Provisional != 0 || len(s.Overrides) != 0 || s.Admission != "ready" {
		t.Fatalf("after the restart %+v", s)
	}
	if code, _ := e.Get("/a/x", gatewaytest.Bearer(t, "carol")...); code != http.StatusForbidden {
		t.Fatalf("carol after the restart: %d", code)
	}
	if code, _ := e.Get("/b/x", gatewaytest.Bearer(t, "bob")...); code != http.StatusOK {
		t.Fatalf("the expired override still applies: %d", code)
	}
	gatewaytest.Interrupt(t, e.Process)
	if code := e.WaitExit(); code != gatewaytest.ExitStopped {
		t.Fatalf("exit status %d after the restart\n%s", code, e.Output)
	}
	for _, id := range []string{fmt.Sprintf("auto-rollback:%d", activated.Provisional), fmt.Sprintf("auto-expire:%d", override.Override)} {
		if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE id = ? AND outcome = 'committed' AND audited_at IS NOT NULL`, id); n != 1 {
			t.Fatalf("%s: %d audited transitions, want 1", id, n)
		}
	}
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE outcome = 'committed' AND audited_at IS NULL`); n != 0 {
		t.Fatalf("%d committed transitions without their audit record", n)
	}

	files := append(e.RotatedAudit(), e.AuditLog)
	records := 0
	for _, file := range files {
		for _, ev := range gatewaytest.AuditLines(t, file) {
			records++
			if ev.Kind == "audit.recovered" {
				t.Fatalf("incomplete record in %s", filepath.Base(file))
			}
		}
	}
	if len(files) < 3 {
		t.Fatalf("%d audit files; the rotation was not exercised", len(files))
	}
	t.Logf("%d audit files, %d records", len(files), records)
}
