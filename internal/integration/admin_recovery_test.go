// Interrupted bootstrap, credential rotation and recovery.

package integration

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// An interrupted bootstrap leaves either the pending enrolment or
// the committed administrator, never a partial one. An interrupted install
// leaves a database that neither startup nor install accepts.
func TestInterruptedBootstrap(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		point     string
		committed bool
	}{
		{"enrol-" + fault.BeforeCommit, false},
		{"enrol-" + fault.AfterCommit, true},
	} {
		t.Run(tc.point, func(t *testing.T) {
			e := gatewaytest.NewEnv(t)
			out, _ := e.RunOperator(gatewaytest.Binaries.Plain, nil, "install", "--admin", "root")
			secret := gatewaytest.EnrolmentSecret(t, out)
			e.Start(gatewaytest.Binaries.Fault, "GATEWAY_FAULT="+tc.point)
			password := testPassword()
			if code, body := enrol(e, "root", secret, password); code != 0 {
				t.Fatalf("enrolment answered %d instead of crashing: %s", code, body)
			}
			if code := e.WaitExit(); code != fault.ExitCode {
				t.Fatalf("exit code %d", code)
			}

			admins := gatewaytest.QueryInt(t, e.Database, `SELECT COUNT(*) FROM administrator`)
			pending := gatewaytest.QueryInt(t, e.Database, `SELECT COUNT(*) FROM enrolment`)
			if tc.committed != (admins == 1) || tc.committed == (pending == 1) || admins+pending != 1 {
				t.Fatalf("after the crash: %d administrators, %d pending enrolments", admins, pending)
			}

			e.Start(gatewaytest.Binaries.Plain)
			if tc.committed {
				e.MustLogin("root", password)
				if code, _ := enrol(e, "root", secret, testPassword()); code != http.StatusUnauthorized {
					t.Fatalf("consumed secret accepted after restart: %d", code)
				}
				// The outcome event lost in the crash is recorded at startup.
				enrolment := func(ev map[string]any) bool {
					if ev["kind"] != audit.TransitionCommitted || ev["reason"] != "reconciled" {
						return false
					}
					id, ok := ev["transition"].(string)
					if !ok {
						t.Fatalf("transition.committed event without a string transition: %v", ev)
					}
					return strings.HasPrefix(id, "enrol:")
				}
				events := e.EventsWhen(func(events []map[string]any) bool { return slices.ContainsFunc(events, enrolment) })
				if !slices.ContainsFunc(events, enrolment) {
					t.Fatal("no reconciled outcome event for the enrolment")
				}
				return
			}
			if _, code := e.Login("root", password); code != http.StatusUnauthorized {
				t.Fatalf("uncommitted enrolment authenticates: %d", code)
			}
			if code, body := enrol(e, "root", secret, password); code != http.StatusCreated {
				t.Fatalf("retry after the interrupted enrolment: %d %s", code, body)
			}
			e.MustLogin("root", password)
		})
	}

	t.Run("install-before-commit", func(t *testing.T) {
		e := gatewaytest.NewEnv(t)
		if _, code := e.RunOperator(gatewaytest.Binaries.Fault, []string{"GATEWAY_FAULT=install-" + fault.BeforeCommit}, "install", "--admin", "root"); code != fault.ExitCode {
			t.Fatalf("install exit code %d", code)
		}
		if n := gatewaytest.QueryInt(t, e.Database, `PRAGMA user_version`); n != 0 {
			t.Fatalf("interrupted install left schema version %d", n)
		}
		e.Start(gatewaytest.Binaries.Plain)
		if health := e.Health(); health != "unavailable" {
			t.Fatalf("health %q", health)
		}
		// Depending on what reached the main file, it is empty or holds no schema.
		if reason := e.UnavailableReason(); !strings.Contains(reason, "schema version 0") && !strings.Contains(reason, "missing or empty") {
			t.Fatalf("reason %q", reason)
		}
		e.Stop()
		if out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "install", "--admin", "root"); code == 0 {
			t.Fatalf("install over the interrupted file succeeded: %s", out)
		}
	})
}

// A password change and a local recovery enrolment replace the
// credential and end every session based on the old one; the recovery
// enrolment stops the old password as soon as the operator issues it.
func TestCredentialRotationAndRecovery(t *testing.T) {
	t.Parallel()
	e, secret := installEnv(t, gatewaytest.Binaries.Plain)
	password := testPassword()
	if code, body := enrol(e, "root", secret, password); code != http.StatusCreated {
		t.Fatalf("enrolment: %d %s", code, body)
	}
	first, second := e.MustLogin("root", password), e.MustLogin("root", password)

	changed := testPassword()
	wrong := string(gatewaytest.MustJSON(map[string]string{"current_password": "not-the-password", "new_password": changed}))
	if code, _, _ := e.As(first, http.MethodPut, "/admin/password", wrong); code != http.StatusUnauthorized {
		t.Fatalf("password change with a wrong current password: %d", code)
	}
	tooShort := string(gatewaytest.MustJSON(map[string]string{"current_password": password, "new_password": "short"}))
	if code, _, _ := e.As(first, http.MethodPut, "/admin/password", tooShort); code != http.StatusBadRequest {
		t.Fatalf("short new password: %d", code)
	}
	change := string(gatewaytest.MustJSON(map[string]string{"current_password": password, "new_password": changed}))
	if code, body, _ := e.As(first, http.MethodPut, "/admin/password", change); code != http.StatusNoContent {
		t.Fatalf("password change: %d %s", code, body)
	}
	for _, s := range []gatewaytest.AdminSession{first, second} {
		if code, _, _ := e.As(s, http.MethodGet, "/admin/session", ""); code != http.StatusUnauthorized {
			t.Fatalf("session after password change: %d", code)
		}
	}
	if _, code := e.Login("root", password); code != http.StatusUnauthorized {
		t.Fatalf("old password after change: %d", code)
	}
	e.MustLogin("root", changed)

	// Local recovery: the operator command refuses to run beside the gateway.
	if out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "enrol", "--admin", "root", "--permissions", "read"); code == 0 ||
		!strings.Contains(out, "held by another gateway process") {
		t.Fatalf("enrol while the gateway runs: %d %s", code, out)
	}
	e.Stop()
	out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "enrol", "--admin", "root", "--permissions", "read")
	if code != 0 {
		t.Fatalf("enrol exited %d: %s", code, out)
	}
	recovery := gatewaytest.EnrolmentSecret(t, out)
	e.Start(gatewaytest.Binaries.Plain)
	if _, code := e.Login("root", changed); code != http.StatusUnauthorized {
		t.Fatalf("old password after the reset: %d", code)
	}

	recovered := testPassword()
	if code, body := enrol(e, "root", recovery, recovered); code != http.StatusCreated || !strings.Contains(body, `["read"]`) {
		t.Fatalf("recovery enrolment: %d %s", code, body)
	}
	if _, code := e.Login("root", changed); code != http.StatusUnauthorized {
		t.Fatalf("replaced password after recovery: %d", code)
	}
	reader := e.MustLogin("root", recovered)
	if code, _, _ := e.As(reader, http.MethodGet, "/admin/status", ""); code != http.StatusOK {
		t.Fatalf("recovered administrator reads: %d", code)
	}
	if code, _, _ := e.As(reader, http.MethodPost, "/admin/candidates", `{"policy":{}}`, "If-Match", `"r0"`, "Idempotency-Key", "recovered-reader-1"); code != http.StatusForbidden {
		t.Fatalf("recovered read-only administrator stages a candidate: %d", code)
	}

	// An expired enrolment is refused.
	e.Stop()
	out, _ = e.RunOperator(gatewaytest.Binaries.Plain, nil, "enrol", "--admin", "late", "--permissions", "read")
	late := gatewaytest.EnrolmentSecret(t, out)
	db := gatewaytest.Inspect(t, e.Database)
	res, err := db.Exec(`UPDATE enrolment SET expires_at = ? WHERE administrator = 'late'`, time.Now().Add(-time.Minute).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("expiry update matched %d enrolments: %v", n, err)
	}
	db.Close()
	e.Start(gatewaytest.Binaries.Plain)
	if code, _ := enrol(e, "late", late, testPassword()); code != http.StatusUnauthorized {
		t.Fatalf("expired enrolment: %d", code)
	}
	e.Shutdown()
	assertAbsent(t, e, password, changed, recovered, recovery, late)
}
