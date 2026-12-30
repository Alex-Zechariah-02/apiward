// The real binary beside a security log that cannot open yet: it starts, refuses
// protected requests and goes on by itself, or ends once the log is refused for good.

package integration

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// openingTime bounds the way from a log that can open to an admitted request: the next
// attempt and the controller's next retry, each a second away at most, and the disk.
const openingTime = 15 * time.Second

// closedLog is a seeded deployment whose log folder does not exist.
func closedLog(t *testing.T) *gatewaytest.Env {
	t.Helper()
	e := gatewaytest.NewEnv(t)
	e.AuditLog = filepath.Join(e.Dir, "logs", "audit.log")
	e.WriteConfig(gatewaytest.ConfigOptions{})
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	return e
}

// metricsAnswer is the status and the body of a page of the metrics listener.
func metricsAnswer(t *testing.T, e *gatewaytest.Env, path string) (int, string) {
	t.Helper()
	client := &http.Client{Timeout: openingTime}
	defer client.CloseIdleConnections()
	reply, err := client.Get("http://" + e.Metrics + path)
	if err != nil {
		t.Fatal(err)
	}
	defer reply.Body.Close()
	body, err := io.ReadAll(reply.Body)
	if err != nil {
		t.Fatal(err)
	}
	return reply.StatusCode, string(body)
}

// assertUnavailable checks that the gateway answers, and forwards nothing.
func assertUnavailable(t *testing.T, e *gatewaytest.Env) {
	t.Helper()
	if code, body := e.Get("/a/x"); code != http.StatusServiceUnavailable || !strings.Contains(body, "gateway_unavailable") {
		t.Errorf("a protected request without a log: %d %s", code, body)
	}
	e.AssertReceipts(0, 0, 0)
	for path, want := range map[string]int{"/livez": http.StatusOK, "/readyz": http.StatusServiceUnavailable, "/metrics": http.StatusOK} {
		if code, body := metricsAnswer(t, e, path); code != want {
			t.Errorf("%s without a log: %d %s, want %d", path, code, body, want)
		}
	}
	if _, metrics := metricsAnswer(t, e, "/metrics"); !strings.Contains(metrics, "gateway_policy_revision 0\n") {
		t.Error("the metrics name a policy in force without a log")
	}
	if health := e.Health(); health != "unavailable" {
		t.Errorf("health %q without a log", health)
	}
	// A sign-in needs its record first.
	if _, code := e.Login(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword); code != http.StatusServiceUnavailable {
		t.Errorf("a sign-in without a log: %d", code)
	}
}

// assertRecovers waits until the gateway admits requests, and checks what it reports.
func assertRecovers(t *testing.T, e *gatewaytest.Env) {
	t.Helper()
	gatewaytest.WaitFor(t, time.Now().Add(openingTime), "an admitted request", func() bool {
		code, _ := e.Get("/a/x")
		return code == http.StatusOK
	})
	if code, body := metricsAnswer(t, e, "/readyz"); code != http.StatusOK {
		t.Errorf("/readyz with an open log: %d %s", code, body)
	}
	if s := e.Status(); s.AuditFailed || s.Admission != "ready" {
		t.Errorf("status %+v with an open log", s)
	}
}

func TestGatewayStartsWithoutItsLogFolder(t *testing.T) {
	t.Parallel()
	e := closedLog(t)
	e.Interruptible = true
	e.Start(gatewaytest.Binaries.Plain)
	assertUnavailable(t, e)
	if line := e.Output.Logged("audit log not open; protected admission refused until it is"); line == nil || line["path"] != e.AuditLog {
		t.Errorf("the closed log is reported as %v\n%s", line, e.Output)
	}
	if err := os.Mkdir(filepath.Dir(e.AuditLog), 0o700); err != nil {
		t.Fatal(err)
	}
	assertRecovers(t, e)
	e.Shutdown() // a log that opened late ends cleanly
	kinds := []string{}
	for _, event := range e.AuditEvents() {
		if kind, ok := event["kind"].(string); ok {
			kinds = append(kinds, kind)
		}
	}
	admitted := slices.Index(kinds, audit.RequestAdmitted)
	for _, kind := range []string{"gateway.started", "controller.reconciled"} {
		if at := slices.Index(kinds, kind); at < 0 || at > admitted {
			t.Errorf("%s is record %d and the first admission %d of %v", kind, at, admitted, kinds)
		}
		if n := gatewaytest.CountKind(e.AuditEvents(), kind); n != 1 {
			t.Errorf("%d records of %s, want 1", n, kind)
		}
	}
}

// What appears in the place of the missing folder can be a log that no attempt opens.
func TestLateRefusalExitsOne(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		file    string // the name of the log's file
		prepare func(t *testing.T, e *gatewaytest.Env, folder string)
		want    string
	}{
		"newer schema": {"audit.log", func(t *testing.T, e *gatewaytest.Env, folder string) {
			ready := filepath.Join(e.Dir, "ready")
			if err := os.Mkdir(ready, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(ready, "audit.log"), []byte("{\"schema\":11}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(ready, folder); err != nil {
				t.Fatal(err)
			}
		}, "has schema 11, which this version cannot continue"},
		"the database's folder": {"state.db", func(t *testing.T, e *gatewaytest.Env, folder string) {
			if err := os.Symlink(e.Dir, folder); err != nil {
				t.Fatalf("creating the symbolic link: %v", err)
			}
		}, "name the same file"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := closedLog(t)
			folder := filepath.Dir(e.AuditLog)
			e.AuditLog = filepath.Join(folder, test.file)
			e.WriteConfig(gatewaytest.ConfigOptions{})
			e.Start(gatewaytest.Binaries.Plain)
			assertUnavailable(t, e)
			test.prepare(t, e, folder)
			if code := e.WaitExit(); code != gatewaytest.ExitFailed {
				t.Errorf("exit status %d, want %d", code, gatewaytest.ExitFailed)
			}
			line := e.Output.Logged("the security log was refused; stopping")
			if cause, ok := line["error"].(string); !ok || !strings.Contains(cause, test.want) {
				t.Errorf("the refusal is reported as %v, want %q\n%s", line, test.want, e.Output)
			}
			if test.file == "audit.log" {
				if text, err := os.ReadFile(e.AuditLog); err != nil || string(text) != "{\"schema\":11}\n" {
					t.Errorf("the refused log holds %q (%v)", text, err)
				}
			}
			gatewaytest.AssertDeploymentFree(t, e.Database)
		})
	}
}
