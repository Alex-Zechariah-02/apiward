// Fetch blocked accounts and administrators: boundaries, persistence across
// rollback and restart, pending outcomes and invalid stored containment.

package integration

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func TestFetchBlockedAccountBoundaries(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	_, password := addAdmin(e, gatewaytest.Binaries.Plain, "reader", "read")
	reader := e.MustLogin("reader", password)
	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	if code, _, _ := e.As(reader, "GET", "/admin/blocked-accounts", ""); code != http.StatusOK {
		t.Errorf("reader list: %d", code)
	}
	if code, _, _ := e.As(reader, "PUT", "/admin/blocked-accounts/alice", `{"reason":"x"}`, "Idempotency-Key", "reader-cannot-block"); code != http.StatusForbidden {
		t.Errorf("reader block: %d", code)
	}
	for i, body := range []string{`{}`, `{"reason":""}`, `{"reason":1}`, `{"reason":"x","reason":"y"}`, `{"Reason":"x"}`, `{"reason":"x","roles":["WRITER"]}`, `{"reason":"` + strings.Repeat("x", store.MaxReason+1) + `"}`} {
		if code, output, _ := e.As(admin, "PUT", "/admin/blocked-accounts/alice", body, "Idempotency-Key", fmt.Sprintf("block-invalid-input-%02d", i)); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", body, code, output)
		}
	}
	for i, body := range []string{"{\"reason\":\"" + string([]byte{0xff}) + "\"}", `{"reason":"\ud800"}`} {
		if code, output, _ := e.As(admin, "PUT", "/admin/blocked-accounts/alice", body, "Idempotency-Key", fmt.Sprintf("block-invalid-unicode-%02d", i)); code != http.StatusBadRequest {
			t.Errorf("invalid Unicode accepted: %d %s", code, output)
		}
	}
	for i, reason := range []string{"x", strings.Repeat("é", store.MaxReason), "\x00"} {
		body, err := json.Marshal(map[string]string{"reason": reason})
		if err != nil {
			t.Fatalf("encoding block body: %v", err)
		}
		if code, output, _ := e.As(admin, "PUT", "/admin/blocked-accounts/alice", string(body), "Idempotency-Key", fmt.Sprintf("block-valid-input-%02d", i)); code != http.StatusOK {
			t.Errorf("valid reason %q: %d %s; gateway: %s", reason, code, output, e.Output.String())
		}
	}
	e.Start(gatewaytest.Binaries.Plain)
	admin = e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	if code, body, _ := e.As(admin, "GET", "/admin/blocked-accounts", ""); code != http.StatusOK {
		t.Fatalf("persisted Unicode: %d %s", code, body)
	} else {
		page := fromJSON[struct {
			Items []store.BlockedAccount `json:"items"`
		}](t, body)
		if len(page.Items) != 1 || page.Items[0].Reason != "\x00" {
			t.Fatalf("stored Unicode changed: %s", body)
		}
	}
	if code, _, _ := e.As(admin, "PUT", "/admin/blocked-accounts/alice", `{"reason":"different"}`, "Idempotency-Key", "block-valid-input-00"); code != http.StatusUnprocessableEntity {
		t.Errorf("conflicting replay: %d", code)
	}
	if code, _, _ := e.As(admin, "DELETE", "/admin/blocked-accounts/alice", "", "Idempotency-Key", "block-valid-input-00"); code != http.StatusUnprocessableEntity {
		t.Errorf("cross-operation replay: %d", code)
	}
	if code, _, _ := e.As(admin, "DELETE", "/admin/blocked-accounts/alice", `{}`, "Idempotency-Key", "block-delete-with-body"); code != http.StatusBadRequest {
		t.Errorf("delete body: %d", code)
	}
	if code, _, _ := e.As(admin, "PUT", "/admin/blocked-accounts/alice", `{"reason":"x"}`); code != http.StatusBadRequest {
		t.Errorf("missing key: %d", code)
	}
	if code, _, _ := e.AdminSend("PUT", "/admin/blocked-accounts/alice", `{"reason":"x"}`, "Cookie", gatewaytest.AdminCookie+"="+admin.Cookie, "Origin", e.AdminOrigin(), "Idempotency-Key", "block-without-csrf"); code != http.StatusForbidden {
		t.Errorf("csrf: %d", code)
	}
	e.EventsWhen(func(events []map[string]any) bool {
		for _, ev := range events {
			if ev["kind"] == "admin.denied" && ev["reason"] == "csrf" {
				return true
			}
		}
		return false
	})
	if code, _, _ := e.AdminSend("GET", "/admin/blocked-accounts", ""); code != http.StatusUnauthorized {
		t.Errorf("unauthenticated read: %d", code)
	}
}

func TestFetchBlockedAccountSurvivesRollbackAndRestart(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	s := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	before := e.Status()
	code, original, _ := e.As(s, http.MethodPut, "/admin/blocked-accounts/alice", `{"reason":"test containment"}`, "Idempotency-Key", "blocked-account-put-01")
	if code != http.StatusOK {
		t.Fatalf("block: %d %s", code, original)
	}
	if after := e.Status(); after.Generation != before.Generation || after.Revision != before.Revision {
		t.Fatal("account blocking changed policy authority")
	}
	if code, replay, _ := e.As(s, http.MethodPut, "/admin/blocked-accounts/alice", `{"reason":"test containment"}`, "Idempotency-Key", "blocked-account-put-01"); code != http.StatusOK || replay != original {
		t.Fatalf("block replay changed result: %d %s", code, replay)
	}
	assertBlocked := func() {
		t.Helper()
		if code, body := e.Get("/a/x", gatewaytest.Bearer(t, "alice")...); code != http.StatusForbidden || !strings.Contains(body, `"account_blocked"`) {
			t.Fatalf("valid blocked token: %d %s", code, body)
		}
		e.AssertReceipts(0, 0, 0)
	}
	assertBlocked()
	_, provisional := e.ProvisionalFrom(s, e.ProtectedPolicy(), 1, 60, "blocked-policy-trial")
	if code, _, body := e.Resolve(s, "rollback", provisional.Provisional, `"r1"`, "blocked-policy-rollback"); code != http.StatusOK {
		t.Fatalf("rollback: %d %s", code, body)
	}
	assertBlocked()
	e.Start(gatewaytest.Binaries.Plain)
	s = e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	assertBlocked()
	code, body, _ := e.As(s, http.MethodGet, "/admin/blocked-accounts", "")
	// Decode the precise member names as well as checking the list shape.
	var raw struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal([]byte(body), &raw); code != http.StatusOK || err != nil || len(raw.Items) != 1 || raw.Items[0]["subject"] != "alice" || raw.Items[0]["reason"] != "test containment" || raw.Items[0]["blocked_by"] != gatewaytest.HarnessAdmin || raw.Items[0]["blocked_at"] == nil {
		t.Fatalf("blocked list: %d %s (%v)", code, body, err)
	}
	code, body, _ = e.As(s, http.MethodDelete, "/admin/blocked-accounts/alice", "", "Idempotency-Key", "blocked-account-delete-01")
	if code != http.StatusOK || !strings.Contains(body, `"unblocked":true`) {
		t.Fatalf("unblock: %d %s", code, body)
	}
	if code, _, _ := e.As(s, http.MethodDelete, "/admin/blocked-accounts/alice", "", "Idempotency-Key", "blocked-account-delete-02"); code != http.StatusNotFound {
		t.Fatalf("unblock of absent account: %d", code)
	}
	if code, body := e.Get("/a/x", gatewaytest.Bearer(t, "alice")...); code != http.StatusOK {
		t.Fatalf("unblocked account: %d %s", code, body)
	}
	e.AssertReceipts(1, 0, 0)
	e.Stop()
	for _, kind := range []string{"account.block", "account.unblock"} {
		if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE kind = ? AND outcome = 'committed' AND audited_at IS NOT NULL`, kind); n != 1 {
			t.Errorf("%s durable history: %d entries, want 1", kind, n)
		}
	}
}

// A block committed and put in force before its outcome event could be
// written is not reported as a change the gateway could not make.
func TestFetchCommittedBlockWithPendingOutcome(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Fault, "GATEWAY_FAULT=audit-fail-published")
	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	code, body, _ := e.As(admin, "PUT", "/admin/blocked-accounts/alice", `{"reason":"outcome pending"}`, "Idempotency-Key", "block-outcome-pending")
	if code != http.StatusServiceUnavailable || strings.TrimSpace(body) != `{"error":"outcome_audit_pending","outcome":"committed"}` {
		t.Fatalf("committed block with a lost outcome event: %d %s", code, body)
	}
	e.Stop()
	e.Start(gatewaytest.Binaries.Plain)
	admin = e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	if code, body, _ := e.As(admin, "GET", "/admin/blocked-accounts", ""); code != http.StatusOK || !strings.Contains(body, `"subject":"alice"`) {
		t.Fatalf("committed block after restart: %d %s", code, body)
	}
}

func TestFetchAdministrators(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	s := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	code, body, _ := e.As(s, http.MethodGet, "/admin/administrators", "")
	var result struct {
		Items []map[string]json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal([]byte(body), &result); code != http.StatusOK || err != nil || len(result.Items) != 1 {
		t.Fatalf("administrators: %d %s (%v)", code, body, err)
	}
	for _, entry := range result.Items {
		if len(entry) != 3 || entry["name"] == nil || entry["permissions"] == nil || entry["status"] == nil {
			t.Fatalf("unexpected administrator fields: %v", entry)
		}
	}
	if strings.Contains(body, "$argon2") || strings.Contains(body, gatewaytest.HarnessPassword) {
		t.Fatal("administrator list exposed credential material")
	}
}

func TestFetchMaximumAdministratorAndIdempotencyKey(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	name := "a" + strings.Repeat("x", 63)
	admin, password := addAdmin(e, gatewaytest.Binaries.Plain, name, "read,read_history,manage_subjects")
	key := strings.Repeat("k", 64)
	code, _, first := blockAccount(e, admin, "alice", "maximum valid identity", key)
	if code != http.StatusOK {
		t.Fatalf("maximum valid actor/key refused: %d %s", code, first)
	}
	e.Start(gatewaytest.Binaries.Plain)
	admin = e.MustLogin(name, password)
	if code, _, again := blockAccount(e, admin, "alice", "maximum valid identity", key); code != http.StatusOK || again != first {
		t.Fatalf("maximum identity replay: %d %s", code, again)
	}
	if code, _, body := blockAccount(e, admin, "alice", "different intent", key); code != http.StatusUnprocessableEntity {
		t.Fatalf("maximum identity conflict: %d %s", code, body)
	}
	e.Stop()
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE actor=? AND kind='account.block' AND outcome='committed'`, name); n != 1 {
		t.Fatalf("maximum identity committed %d times", n)
	}
}

func TestFetchInvalidStoredContainmentFailsClosed(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	db := gatewaytest.Inspect(t, e.Database)
	if _, err := db.Exec(`INSERT INTO blocked_account(subject,reason,blocked_by,blocked_at) VALUES (?,?,?,0)`, "alice", strings.Repeat("x", store.MaxReason+1), gatewaytest.HarnessAdmin); err != nil {
		t.Fatal(err)
	}
	db.Close()
	e.Start(gatewaytest.Binaries.Plain)
	if health := e.Health(); health != "unavailable" {
		t.Fatalf("invalid containment was published: %s", health)
	}
	if code, _ := e.Get("/a/x", gatewaytest.Bearer(t, "bob")...); code != http.StatusServiceUnavailable {
		t.Fatalf("invalid authority admitted: %d", code)
	}
	e.AssertReceipts(0, 0, 0)
}
