// Blocked-account changes, refusals, concurrency and retries.

package integration

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// The six membership regression scenarios now exercise independent account
// containment. Version 4 has no membership routes or policy-owned accounts.
func blockAccount(e *gatewaytest.Env, s gatewaytest.AdminSession, id, reason, key string) (int, store.BlockedAccount, string) {
	e.T.Helper()
	payload, err := json.Marshal(map[string]string{"reason": reason})
	if err != nil {
		e.T.Fatalf("encoding block body: %v", err)
	}
	code, body, _ := e.As(s, "PUT", "/admin/blocked-accounts/"+id, string(payload), "Idempotency-Key", key)
	var entry store.BlockedAccount
	if err := json.Unmarshal([]byte(body), &entry); err != nil {
		e.T.Fatalf("decoding block body: %v: %s", err, body)
	}
	return code, entry, body
}

func unblockAccount(e *gatewaytest.Env, s gatewaytest.AdminSession, id, key string) (int, string) {
	e.T.Helper()
	code, body, _ := e.As(s, "DELETE", "/admin/blocked-accounts/"+id, "", "Idempotency-Key", key)
	return code, body
}

func TestMembershipChangePublishes(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	before := e.Status()
	code, entry, body := blockAccount(e, admin, "alice", "contain account", "account-publish-block")
	if code != http.StatusOK || entry.Subject != "alice" || entry.BlockedBy != gatewaytest.HarnessAdmin || entry.BlockedAt.IsZero() {
		t.Fatalf("block: %d %s", code, body)
	}
	if code, body := e.Get("/a/x", gatewaytest.Bearer(t, "alice")...); code != http.StatusForbidden || !strings.Contains(body, "account_blocked") {
		t.Fatalf("blocked: %d %s", code, body)
	}
	if code, _ := e.Get("/a/x", gatewaytest.Bearer(t, "bob")...); code != http.StatusOK {
		t.Fatal("unrelated account was changed")
	}
	if code, body := unblockAccount(e, admin, "alice", "account-publish-unblock"); code != http.StatusOK {
		t.Fatalf("unblock: %d %s", code, body)
	}
	if code, _ := e.Get("/a/x", gatewaytest.Bearer(t, "alice")...); code != http.StatusOK {
		t.Fatal("unblock was not published")
	}
	e.AssertReceipts(2, 0, 0)
	if after := e.Status(); after.Generation != before.Generation || after.Revision != before.Revision {
		t.Fatal("containment changed policy authority")
	}
	for _, tc := range []struct{ key, kind string }{{"account-publish-block", "account.block"}, {"account-publish-unblock", "account.unblock"}} {
		code, body, _ := e.As(admin, "GET", "/admin/history/admin:"+gatewaytest.HarnessAdmin+":"+tc.key, "")
		history := fromJSON[store.HistoryEntry](t, body)
		if code != http.StatusOK || history.Actor != gatewaytest.HarnessAdmin || history.Kind != tc.kind || history.Target != "alice" || history.Revision != 0 || history.AuditedAt == nil {
			t.Fatalf("history: %d %s", code, body)
		}
	}
	e.Stop()
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM revision`); n != 1 {
		t.Fatalf("%d policy revisions", n)
	}
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM blocked_account`); n != 0 {
		t.Fatalf("%d blocked entries", n)
	}
	events := e.AuditEvents()
	for _, kind := range []string{"account.block", "account.unblock"} {
		if n := gatewaytest.CountKind(events, kind); n != 1 {
			t.Errorf("%s outcomes %d", kind, n)
		}
	}
}

func TestMembershipRefusals(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	before := e.Status()
	for i, body := range []string{
		`{}`, `{"reason":""}`, `{"reason":7}`, `{"reason":"x","roles":["WRITER"]}`,
		`{"reason":"x","permits":[]}`, `{"reason":"x","roles_catalogue":["ADMIN"]}`,
		`{"reason":"x","id":"bob"}`, `{"reason":"x","operations":[]}`,
		`{"status":"active","roles":["READER"]}`, `{"reason":"` + strings.Repeat("x", 201) + `"}`,
	} {
		if code, data, _ := e.As(admin, "PUT", "/admin/blocked-accounts/alice", body, "Idempotency-Key", fmt.Sprintf("account-refused-%02d", i)); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", body, code, data)
		}
	}
	if code, body := unblockAccount(e, admin, "nobody", "account-refused-absent"); code != http.StatusNotFound || !strings.Contains(body, "not_found") {
		t.Fatalf("absent unblock: %d %s", code, body)
	}
	for _, id := range []string{"has%20space", "tab%09x", "%C3%A9", strings.Repeat("x", 129)} {
		if code, _, _ := blockAccount(e, admin, id, "reason", "account-invalid-subject"); code != http.StatusBadRequest && code != http.StatusNotFound {
			t.Errorf("id %q: %d", id, code)
		}
	}
	for _, path := range []string{"/admin/roles/WRITER", "/admin/permits", "/admin/subjects/alice", "/admin/subjects/alice/roles"} {
		if code, _, _ := e.As(admin, "PUT", path, `{}`, "Idempotency-Key", "account-removed-routes"); code != http.StatusNotFound {
			t.Errorf("removed route %s: %d", path, code)
		}
	}
	if after := e.Status(); after.Generation != before.Generation || after.Revision != before.Revision {
		t.Fatal("refused mutations changed policy")
	}
	if code, _ := e.Get("/a/x", gatewaytest.Bearer(t, "alice")...); code != http.StatusOK {
		t.Fatal("refused block contained alice")
	}
	e.Stop()
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM blocked_account`); n != 0 {
		t.Fatalf("%d blocks from refused input", n)
	}
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM revision`); n != 1 {
		t.Fatalf("%d revisions from refused input", n)
	}
}

func TestConcurrentMembershipEdits(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	_, password := addAdmin(e, gatewaytest.Binaries.Plain, "second", "read,manage_subjects")
	admins := []gatewaytest.AdminSession{e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword), e.MustLogin("second", password)}
	for round := range 5 {
		entries := make([]store.BlockedAccount, 2)
		codes := make([]int, 2)
		var wg sync.WaitGroup
		for i := range 2 {
			wg.Go(func() {
				codes[i], entries[i], _ = blockAccount(e, admins[i], "alice", fmt.Sprintf("reason-%d-%d", round, i), fmt.Sprintf("account-concurrent-%d-%d", round, i))
			})
		}
		wg.Wait()
		if codes[0] != http.StatusOK || codes[1] != http.StatusOK {
			t.Fatalf("concurrent updates: %v", codes)
		}
		code, body, _ := e.As(admins[0], "GET", "/admin/blocked-accounts", "")
		got := fromJSON[struct {
			Items []store.BlockedAccount `json:"items"`
		}](t, body)
		if code != http.StatusOK || len(got.Items) != 1 || !slices.Contains(entries, got.Items[0]) {
			t.Fatalf("torn concurrent result: %d %s %+v", code, body, entries)
		}
	}
	e.Stop()
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE kind='account.block' AND outcome='committed' AND audited_at IS NOT NULL`); n != 10 {
		t.Fatalf("durable updates %d", n)
	}
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM revision`); n != 1 {
		t.Fatalf("containment created %d policy revisions", n)
	}
}

func TestMembershipRetryIsIdempotent(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	code, _, first := blockAccount(e, admin, "alice", "first reason", "account-idempotent-key")
	if code != http.StatusOK {
		t.Fatalf("block: %d %s", code, first)
	}
	for range 3 {
		if code, _, again := blockAccount(e, admin, "alice", "first reason", "account-idempotent-key"); code != http.StatusOK || again != first {
			t.Fatalf("replay: %d %s", code, again)
		}
	}
	if code, _, body := blockAccount(e, admin, "alice", "different reason", "account-idempotent-key"); code != http.StatusUnprocessableEntity || !strings.Contains(body, "transition_id_reused") {
		t.Fatalf("body conflict: %d %s", code, body)
	}
	if code, body := unblockAccount(e, admin, "alice", "account-idempotent-key"); code != http.StatusUnprocessableEntity {
		t.Fatalf("kind conflict: %d %s", code, body)
	}
	if code, body := unblockAccount(e, admin, "alice", "account-idempotent-delete"); code != http.StatusOK {
		t.Fatalf("unblock: %d %s", code, body)
	}
	// Replaying the earlier block returns its original receipt without reblocking.
	if code, _, again := blockAccount(e, admin, "alice", "first reason", "account-idempotent-key"); code != http.StatusOK || again != first {
		t.Fatalf("old replay: %d %s", code, again)
	}
	if code, _ := e.Get("/a/x", gatewaytest.Bearer(t, "alice")...); code != http.StatusOK {
		t.Fatal("replay reapplied an old block")
	}
	e.Stop()
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE kind='account.block' AND outcome='committed'`); n != 1 {
		t.Fatalf("block applied %d times", n)
	}
	if n := gatewaytest.CountKind(e.AuditEvents(), "account.block"); n != 1 {
		t.Fatalf("block outcome recorded %d times", n)
	}
}
