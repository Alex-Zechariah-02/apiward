// Migration of databases holding overrides.

package integration

import (
	"database/sql"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// A schema version 2 database, including one with a provisional base, is
// served only after the migrate command; afterwards overrides can be used.
func TestMigrateFromVersionTwo(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	candidate := upstreamCandidate(e)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{Version: 2, Provisional: &candidate, Deadline: time.Now().Add(time.Hour)})
	e.Start(gatewaytest.Binaries.Plain)
	if reason := e.UnavailableReason(); !strings.Contains(reason, "schema version 2") || !strings.Contains(reason, "migrate") {
		t.Fatalf("reason %q", reason)
	}
	e.Stop()
	if out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "migrate"); code != 0 || !strings.Contains(out, fmt.Sprintf("from schema version 2 to %d", store.DatabaseVersion)) {
		t.Fatalf("migrate exited %d: %s", code, out)
	}
	e.Start(gatewaytest.Binaries.Plain)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	if s := e.Status(); s.Provisional != 2 || s.Confirmed != 1 {
		t.Fatalf("status after migration %+v", s)
	}
	if code, outcome, body := e.CreateOverride(harness, gatewaytest.OperationContainment("read-b", 60), `"r1"`, "migrated-create-01"); code != http.StatusConflict || outcome.Reason != "PROVISIONAL_ACTIVE" {
		t.Fatalf("creation while provisional: %d %s", code, body)
	}
	if code, _, body := e.Resolve(harness, "rollback", 2, `"r1"`, "migrated-rollback-01"); code != http.StatusOK {
		t.Fatalf("rollback: %d %s", code, body)
	}
	e.MustOverride(harness, gatewaytest.OperationContainment("read-b", 60), `"r1"`, "migrated-create-02")
	if probe(e, "bob", http.MethodGet, "/b/x") != http.StatusForbidden {
		t.Fatal("override after migration not enforced")
	}
}

// version3Grant is the request that created writeVersion3Overrides' active override.
var version3Grant = permitOverride(store.OverrideException, "READER", "write-a", 3600)

// writeVersion3Overrides adds to a seeded database the override history a
// schema version 3 gateway records: override 1 revoked, 2 expired, 3
// quarantined by an earlier restore and 4 active, each with its committed,
// published and audited transitions. The revocation and the active override's
// creation carry the digests of their Admin API requests, so they can be
// replayed.
func writeVersion3Overrides(t *testing.T, path string) {
	t.Helper()
	now := time.Now()
	ms := func(d time.Duration) int64 { return now.Add(d).UnixMilli() }
	db := gatewaytest.Inspect(t, path)
	revoke, err := store.Digest("tpo.revoke", "override 1", sql.NullInt64{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := store.Digest("tpo.create", "override", sql.NullInt64{Int64: 1, Valid: true}, version3Grant)
	if err != nil {
		t.Fatal(err)
	}
	transition := `INSERT INTO transition (id, kind, actor, target, expected, digest, outcome, reason, committed_at, published_at, published_by, audited_at)
		VALUES (?, ?, ?, ?, ?, ?, 'committed', '', ?, ?, 'publisher', ?)`
	transitions := []struct {
		id, kind, actor, target string
		expected                any
		digest                  string
		at                      int64
	}{
		{"admin:harness:version3-grant-00001", "tpo.create", gatewaytest.HarnessAdmin, "override", 1, "version3-grant", ms(-2 * time.Hour)},
		{"admin:harness:version3-revoke-0001", "tpo.revoke", gatewaytest.HarnessAdmin, "override 1", nil, revoke, ms(-119 * time.Minute)},
		{"admin:harness:version3-close-00001", "tpo.create", gatewaytest.HarnessAdmin, "override", 1, "version3-close", ms(-2 * time.Hour)},
		{"auto-expire:2", "tpo.expire", "controller", "override 2", nil, "auto-expire:2", ms(-119 * time.Minute)},
		{"admin:harness:version3-limit-00001", "tpo.create", gatewaytest.HarnessAdmin, "override", 1, "version3-limit", ms(-2 * time.Hour)},
		{"operator:restore:" + strings.Repeat("e", 32), "operator.restore", "operator", "older.db", nil, "version3-restore", ms(-118 * time.Minute)},
		{"admin:harness:version3-grant-00002", "tpo.create", gatewaytest.HarnessAdmin, "override", 1,
			grant, ms(-time.Minute)},
	}
	for _, tr := range transitions {
		if _, err := db.Exec(transition, tr.id, tr.kind, tr.actor, tr.target, tr.expected, tr.digest, tr.at, tr.at, tr.at); err != nil {
			t.Fatalf("transition %s: %v", tr.id, err)
		}
	}
	override := `INSERT INTO override (id, type, control, operation, role, target, base, created_at, expires_at, actor, creation, status, resolved_at, resolved_by, resolution)
		VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, 'harness', ?, ?, ?, ?, ?)`
	overrides := [][]any{
		{1, store.OverrideException, store.ControlPermit, "write-a", "READER", "permit:READER:write-a", ms(-2 * time.Hour), ms(-110 * time.Minute),
			"admin:harness:version3-grant-00001", store.OverrideRevoked, ms(-119 * time.Minute), gatewaytest.HarnessAdmin, "admin:harness:version3-revoke-0001"},
		{2, store.OverrideContainment, store.ControlOperation, "read-b", nil, "operation:read-b", ms(-2 * time.Hour), ms(-119 * time.Minute),
			"admin:harness:version3-close-00001", store.OverrideExpired, ms(-119 * time.Minute), "controller", "auto-expire:2"},
		{3, store.OverrideContainment, store.ControlPermit, "read-a", "READER", "permit:READER:read-a", ms(-2 * time.Hour), ms(time.Hour),
			"admin:harness:version3-limit-00001", store.OverrideQuarantined, ms(-118 * time.Minute), "operator", "operator:restore:" + strings.Repeat("e", 32)},
		{4, store.OverrideException, store.ControlPermit, "write-a", "READER", "permit:READER:write-a", ms(-time.Minute), ms(59 * time.Minute),
			"admin:harness:version3-grant-00002", store.OverrideActive, nil, nil, nil},
	}
	for _, o := range overrides {
		if _, err := db.Exec(override, o...); err != nil {
			t.Fatalf("override %v: %v", o[0], err)
		}
	}
	db.Close()
}

// The active override of a migrated version 3 database stays enforced and can
// be revoked. Its rows are written relative to the current time, because the
// frozen fixture's override has expired.
func TestMigrateKeepsLiveOverride(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{Version: 3})
	writeVersion3Overrides(t, e.Database)
	if out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "migrate"); code != 0 {
		t.Fatalf("migrate exited %d: %s", code, out)
	}
	e.Start(gatewaytest.Binaries.Plain)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	if s := e.Status(); !slices.Equal(s.Overrides, []int64{4}) {
		t.Fatalf("status after migration %+v", s)
	}
	if code := probe(e, "bob", http.MethodPost, "/a/item"); code != http.StatusOK {
		t.Fatalf("active override after migration: %d", code)
	}
	if code, ended, body := revokeOverride(e, harness, 4, "version4-revoke-0001"); code != http.StatusOK || ended.Disposition != store.OverrideRevoked {
		t.Fatalf("revocation after migration: %d %s", code, body)
	}
	if code := probe(e, "bob", http.MethodPost, "/a/item"); code != http.StatusForbidden {
		t.Fatalf("revoked override after migration: %d", code)
	}
	e.Stop()
	if list := storedOverrides(t, e.Database); len(list) != 4 || list[3].Status != store.OverrideRevoked || list[3].Resolution != "admin:harness:version4-revoke-0001" {
		t.Fatalf("overrides after the revocation %+v", list)
	}
}
