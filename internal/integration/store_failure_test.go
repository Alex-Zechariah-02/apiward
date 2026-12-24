// Untrusted databases, crashes inside commits and outcome failures.

package integration

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// Startup refuses a database it must not trust, admits
// nothing, and accepts no mutation.
func TestStartupRefusesUntrustedDatabase(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		change []string
		reason string
	}{
		{"extra index", []string{`CREATE INDEX extra ON revision (actor)`}, "schema differs"},
		{"added column", []string{`ALTER TABLE revision ADD COLUMN note TEXT`}, "schema differs"},
		{"dropped table", []string{`DROP TABLE enrolment`}, "schema differs"},
		{"newer schema version", []string{fmt.Sprintf(`PRAGMA user_version = %d`, store.DatabaseVersion+1)}, fmt.Sprintf("schema version %d", store.DatabaseVersion+1)},
		{"altered stored policy", []string{`UPDATE revision SET document = CAST('{"schema_version":4}' AS BLOB) WHERE id = 1`}, "checksum mismatch"},
		{"dangling confirmed base", []string{`PRAGMA foreign_keys = OFF`, `UPDATE base SET confirmed = 99`}, "foreign key check failed"},
		{"dangling revision parent", []string{`PRAGMA foreign_keys = OFF`, `UPDATE revision SET parent = 99 WHERE id = 1`}, "foreign key check failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := gatewaytest.NewEnv(t)
			gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
			db, err := sql.Open("sqlite", store.DatabaseURI(e.Database))
			if err != nil {
				t.Fatal(err)
			}
			db.SetMaxOpenConns(1)
			for _, statement := range tc.change {
				if _, err := db.Exec(statement); err != nil {
					t.Fatalf("%s: %v", statement, err)
				}
			}
			db.Close()

			e.Start(gatewaytest.Binaries.Plain)
			if health := e.Health(); health != "unavailable" {
				t.Fatalf("health %q", health)
			}
			if reason := e.UnavailableReason(); !strings.Contains(reason, tc.reason) {
				t.Fatalf("reason %q, want %q", reason, tc.reason)
			}
			if code, _ := e.Get("/a/x", "Authorization", "Bearer "+gatewaytest.Issuer.TokenFor(t, "alice")); code != http.StatusServiceUnavailable {
				t.Fatalf("data plane: %d", code)
			}
			// No mutation is accepted. Where the administrator records still
			// allow a sign-in, the change itself is refused; elsewhere the
			// sign-in every change needs is.
			session, code := e.Login(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
			switch code {
			case http.StatusServiceUnavailable:
			case http.StatusCreated:
				code, body, _ := e.As(session, http.MethodPut, "/admin/blocked-accounts/alice", `{"reason":"contain"}`,
					"If-Match", `"r1"`, "Idempotency-Key", "untrusted-database-1")
				if code != http.StatusServiceUnavailable {
					t.Fatalf("membership change on an untrusted database: %d %s", code, body)
				}
			default:
				t.Fatalf("sign-in on an untrusted database: %d", code)
			}
			e.AssertReceipts(0, 0, 0)
		})
	}
}

// A crash between the two halves of the commit transaction
// leaves neither half; the retried change then applies once.
func TestCrashInsideCommit(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Fault, "GATEWAY_FAULT="+fault.CommitPartway)
	if code, body, _ := e.HarnessCall("PUT", "/admin/blocked-accounts/alice", `{"reason":"contain"}`, "Idempotency-Key", "crash-inside-commit"); code != 0 {
		t.Fatalf("mutation answered %d: %s", code, body)
	}
	if code := e.WaitExit(); code != fault.ExitCode {
		t.Fatalf("exit %d", code)
	}
	for query, want := range map[string]int{
		`SELECT count(*) FROM revision`:                 1,
		`SELECT confirmed FROM base`:                    1,
		`SELECT count(*) FROM transition`:               0,
		`SELECT count(*) FROM blocked_account`:          0,
		`SELECT count(*) FROM control_result`:           0,
		`SELECT count(*) FROM pragma_foreign_key_check`: 0,
	} {
		if n := gatewaytest.QueryInt(t, e.Database, query); n != want {
			t.Fatalf("%s: %d want %d", query, n, want)
		}
	}
	e.Start(gatewaytest.Binaries.Plain)
	if code, _ := e.Get("/a/x", gatewaytest.Bearer(t, "alice")...); code != http.StatusOK {
		t.Fatal("uncommitted block survived")
	}
	if code, body, _ := e.HarnessCall("PUT", "/admin/blocked-accounts/alice", `{"reason":"contain"}`, "Idempotency-Key", "crash-inside-commit"); code != http.StatusOK {
		t.Fatalf("retry: %d %s", code, body)
	}
	if code, _ := e.Get("/a/x", gatewaytest.Bearer(t, "alice")...); code != http.StatusForbidden {
		t.Fatal("committed retry did not contain account")
	}
	e.AssertReceipts(1, 0, 0)
}

// When the outcome event of a committed change cannot be written,
// the reply says the change is committed with its outcome event pending,
// admission stops, and the next startup records the event from the database.
func TestOutcomeEventFailure(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Fault, "GATEWAY_FAULT=audit-fail-published")
	header := []string{"Idempotency-Key", "outcome-event-fails"}
	code, body, _ := e.HarnessCall("PUT", "/admin/blocked-accounts/alice", `{"reason":"contain"}`, header...)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("unacknowledged outcome: %d %s", code, body)
	}
	if status := e.Status(); status.State != "audit_reconcile_failed" || status.Generation != "" {
		t.Fatalf("status %+v", status)
	}
	if code, _ := e.Get("/a/x", gatewaytest.Bearer(t, "bob")...); code != http.StatusServiceUnavailable {
		t.Fatal("admitted with failed durable audit")
	}
	e.AssertReceipts(0, 0, 0)
	if code, _, _ := e.HarnessCall("PUT", "/admin/blocked-accounts/alice", `{"reason":"contain"}`, header...); code != http.StatusServiceUnavailable {
		t.Fatalf("unacknowledged replay: %d", code)
	}
	e.Stop()
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE id='admin:harness:outcome-event-fails' AND audited_at IS NULL`); n != 1 {
		t.Fatalf("pending outcome %d", n)
	}
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM blocked_account WHERE subject='alice'`); n != 1 {
		t.Fatal("committed containment was lost")
	}
	e.Start(gatewaytest.Binaries.Plain)
	count := 0
	for _, event := range e.AuditEvents() {
		if event["kind"] == "account.block" && event["transition"] == "admin:harness:outcome-event-fails" {
			count++
			if event["reason"] != "reconciled" || event["actor"] != gatewaytest.HarnessAdmin {
				t.Fatalf("reconciled outcome %v", event)
			}
		}
	}
	if count != 1 {
		t.Fatalf("reconciled outcomes %d", count)
	}
	if code, body, _ := e.HarnessCall("PUT", "/admin/blocked-accounts/alice", `{"reason":"contain"}`, header...); code != http.StatusOK {
		t.Fatalf("settled replay: %d %s", code, body)
	}
	if code, _ := e.Get("/a/x", gatewaytest.Bearer(t, "alice")...); code != http.StatusForbidden {
		t.Fatal("reconciled block was lost")
	}
	e.Stop()
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE audited_at IS NULL`); n != 0 {
		t.Fatalf("unaudited transitions %d", n)
	}
}

// A crash at each boundary of containment publication ends,
// after restart, in either the old or the new blocked state, and the
// administrator's retry with the same key settles it exactly once.
func TestMembershipChangeSurvivesCrash(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		point       string
		committed   bool
		publishedBy string
	}{
		{fault.BeforeCommit, false, "publisher"},
		{fault.AfterCommit, true, "reconciliation"},
		{fault.AfterSwap, true, "reconciliation"},
		{fault.AfterReceipt, true, "publisher"},
		{fault.AfterOutcome, true, "publisher"},
	} {
		t.Run(tc.point, func(t *testing.T) {
			e := gatewaytest.NewEnv(t)
			gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
			e.Start(gatewaytest.Binaries.Fault, "GATEWAY_FAULT="+tc.point)
			header := []string{"Idempotency-Key", "membership-crash-key"}
			if code, body, _ := e.HarnessCall("PUT", "/admin/blocked-accounts/alice", `{"reason":"contain"}`, header...); code != 0 {
				t.Fatalf("change answered %d: %s", code, body)
			}
			if code := e.WaitExit(); code != fault.ExitCode {
				t.Fatalf("exit %d", code)
			}
			wantBlocked := 0
			if tc.committed {
				wantBlocked = 1
			}
			if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM blocked_account`); n != wantBlocked {
				t.Fatalf("blocks %d want %d", n, wantBlocked)
			}
			if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM revision`); n != 1 {
				t.Fatalf("policy changed: %d revisions", n)
			}
			e.Start(gatewaytest.Binaries.Plain)
			want := http.StatusOK
			if tc.committed {
				want = http.StatusForbidden
			}
			if code, _ := e.Get("/a/x", gatewaytest.Bearer(t, "alice")...); code != want {
				t.Fatalf("after restart: %d want %d", code, want)
			}
			if code, body, _ := e.HarnessCall("PUT", "/admin/blocked-accounts/alice", `{"reason":"contain"}`, header...); code != http.StatusOK {
				t.Fatalf("retry: %d %s", code, body)
			}
			code, body, _ := e.HarnessCall("GET", "/admin/history/admin:"+gatewaytest.HarnessAdmin+":membership-crash-key", "")
			if code != http.StatusOK {
				t.Fatalf("history: %d %s", code, body)
			}
			if history := fromJSON[store.HistoryEntry](t, body); history.PublishedBy != tc.publishedBy || history.AuditedAt == nil {
				t.Fatalf("history %s", body)
			}
			if code, _ := e.Get("/a/x", gatewaytest.Bearer(t, "alice")...); code != http.StatusForbidden {
				t.Fatal("retry not contained")
			}
			e.Stop()
			if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE id='admin:harness:membership-crash-key'`); n != 1 {
				t.Fatalf("repeated commit %d", n)
			}
			if n := gatewaytest.CountKind(e.AuditEvents(), "account.block"); n != 1 {
				t.Fatalf("repeated outcome %d", n)
			}
		})
	}
}
