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

	"github.com/Alex-Zechariah-02/apiward/internal/fault"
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

// A schema version 3 database, with overrides in every state, is served only
// after the migrate command. The migration keeps every override and every
// earlier record exactly as stored and produces exactly the schema an
// installation creates; a database held by another process, an interrupted
// migration and damaged or newer databases are left unchanged. Afterwards
// transitions recorded before the migration replay to their receipts, and the
// active override is still enforced and can be revoked.
func TestMigrateFromVersionThree(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{Version: 3})
	writeVersion3Overrides(t, e.Database)
	before := map[string][]string{}
	for _, table := range []string{"override", "revision", "base", "candidate", "administrator", "enrolment", "activation", "transition"} {
		before[table] = gatewaytest.QueryRows(t, e.Database, `SELECT * FROM `+table+` ORDER BY rowid`)
	}
	expectVersion3 := func(stage string) {
		t.Helper()
		db := gatewaytest.Inspect(t, e.Database)
		if err := store.CheckDatabaseSchema(t.Context(), db, 3); err != nil || gatewaytest.Count(t, db, `PRAGMA user_version`) != 3 {
			t.Fatalf("%s: not the version 3 schema: %v", stage, err)
		}
		db.Close()
		for table, rows := range before {
			if after := gatewaytest.QueryRows(t, e.Database, `SELECT * FROM `+table+` ORDER BY rowid`); !slices.Equal(after, rows) {
				t.Fatalf("%s: table %s changed", stage, table)
			}
		}
	}

	e.Start(gatewaytest.Binaries.Plain)
	if reason := e.UnavailableReason(); !strings.Contains(reason, "schema version 3") || !strings.Contains(reason, "migrate") {
		t.Fatalf("reason %q", reason)
	}
	e.Stop()

	// The database is held as a running gateway holds its own.
	held, err := store.Connect(t.Context(), e.Database, "WAL")
	if err != nil {
		t.Fatal(err)
	}
	if out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "migrate"); code == 0 || !strings.Contains(out, "held by another gateway process") {
		t.Fatalf("migrate of a held database: %d %s", code, out)
	}
	held.Close()
	expectVersion3("after a refused migration")
	if out, code := e.RunOperator(gatewaytest.Binaries.Fault, []string{"GATEWAY_FAULT=migrate-before-commit"}, "migrate"); code != fault.ExitCode {
		t.Fatalf("interrupted migrate exited %d: %s", code, out)
	}
	expectVersion3("after an interrupted migration")

	if out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "migrate"); code != 0 || !strings.Contains(out, fmt.Sprintf("from schema version 3 to %d", store.DatabaseVersion)) {
		t.Fatalf("migrate exited %d: %s", code, out)
	}
	if out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "migrate"); code == 0 || !strings.Contains(out, "cannot be migrated") {
		t.Fatalf("second migrate: %d %s", code, out)
	}
	installed := gatewaytest.NewEnv(t)
	if out, code := installed.RunOperator(gatewaytest.Binaries.Plain, nil, "install", "--admin", "root"); code != 0 {
		t.Fatalf("install exited %d: %s", code, out)
	}
	schema := `SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name`
	if migrated, fresh := gatewaytest.QueryRows(t, e.Database, schema), gatewaytest.QueryRows(t, installed.Database, schema); !slices.Equal(migrated, fresh) {
		t.Fatalf("migrated schema differs from an installed one:\n%v\n%v", migrated, fresh)
	}
	for table, rows := range before {
		after := gatewaytest.QueryRows(t, e.Database, `SELECT * FROM `+table+` ORDER BY rowid`)
		if table == "transition" {
			// The migration adds its own record and the field column, NULL in every row.
			after = gatewaytest.QueryRows(t, e.Database, `SELECT id, kind, actor, target, expected, digest, outcome, reason, result_revision, result_candidate, committed_at, published_at, published_by, audited_at FROM transition ORDER BY rowid`)
			if len(after) != len(rows)+1 || !slices.Equal(after[:len(rows)], rows) {
				t.Fatalf("transitions after the migration:\n%v", after)
			}
			continue
		}
		if !slices.Equal(after, rows) {
			t.Fatalf("table %s changed by the migration:\n%v\n%v", table, rows, after)
		}
	}
	for query, want := range map[string]int{
		`PRAGMA user_version`: store.DatabaseVersion,
		`SELECT COUNT(*) FROM transition WHERE kind = 'operator.migrate' AND outcome = 'committed' AND audited_at IS NOT NULL`: 1,
		`SELECT COUNT(*) FROM pragma_foreign_key_check`:           0,
		`SELECT COUNT(*) FROM transition WHERE field IS NOT NULL`: 0,
	} {
		if n := gatewaytest.QueryInt(t, e.Database, query); n != want {
			t.Fatalf("%s = %d, want %d", query, n, want)
		}
	}
	if check := gatewaytest.QueryString(t, e.Database, `PRAGMA integrity_check`); check != "ok" {
		t.Fatalf("integrity check %q", check)
	}

	e.Start(gatewaytest.Binaries.Plain)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	if s := e.Status(); s.State != store.ModeNormal || !slices.Equal(s.Overrides, []int64{4}) {
		t.Fatalf("status after migration %+v", s)
	}
	code, replayed, body := revokeOverride(e, harness, 1, "version3-revoke-0001")
	if code != http.StatusOK || replayed.Transition != "admin:harness:version3-revoke-0001" || replayed.Override != 1 || replayed.Disposition != store.OverrideRevoked {
		t.Fatalf("replayed revocation: %d %s", code, body)
	}
	code, replayed, body = e.CreateOverride(harness, version3Grant, `"r1"`, "version3-grant-00002")
	if code != http.StatusCreated || replayed.Override != 4 || replayed.Disposition != "" {
		t.Fatalf("replayed creation: %d %s", code, body)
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

	// Damaged or newer databases are refused unchanged. Damage is written as
	// something other than the gateway would write it: with foreign key or
	// CHECK enforcement off, and any guard in the way removed and put back
	// unchanged.
	withoutGuards := func(db *sql.DB, triggers []string, statements ...string) {
		saved := make([]string, len(triggers))
		for i, name := range triggers {
			if err := db.QueryRow(`SELECT sql FROM sqlite_schema WHERE name = ?`, name).Scan(&saved[i]); err != nil {
				t.Fatal(err)
			}
			mustExec(t, db, `DROP TRIGGER `+name)
		}
		mustExec(t, db, statements...)
		mustExec(t, db, saved...)
	}
	refusals := []struct {
		name    string
		version int
		damage  func(db *sql.DB)
		reason  string
	}{
		{"newer schema version", store.DatabaseVersion, func(db *sql.DB) {
			mustExec(t, db, fmt.Sprintf(`PRAGMA user_version = %d`, store.DatabaseVersion+1))
		}, fmt.Sprintf("schema version %d cannot be migrated", store.DatabaseVersion+1)},
		{"override naming a missing revision", 3, func(db *sql.DB) {
			withoutGuards(db, []string{"override_fixed"}, `PRAGMA foreign_keys = OFF`, `UPDATE override SET base = 99 WHERE id = 4`)
		}, "FOREIGN KEY constraint failed"},
		{"override outside its constraints", 3, func(db *sql.DB) {
			withoutGuards(db, []string{"override_final"}, `PRAGMA ignore_check_constraints = ON`, `UPDATE override SET resolved_by = NULL WHERE id = 1`)
		}, "CHECK constraint failed"},
		{"transition naming a missing revision", 3, func(db *sql.DB) {
			mustExec(t, db, `PRAGMA foreign_keys = OFF`, `UPDATE transition SET result_revision = 99 WHERE id = 'auto-expire:2'`)
		}, "foreign key check failed"},
		{"administrator outside its constraints", 3, func(db *sql.DB) {
			mustExec(t, db, `PRAGMA ignore_check_constraints = ON`, `UPDATE administrator SET permissions = 16`)
		}, "integrity check failed"},
	}
	for _, r := range refusals {
		other := gatewaytest.NewEnv(t)
		gatewaytest.Seed(t, other.Database, other.ProtectedPolicy(), gatewaytest.SeedOptions{Version: r.version})
		if r.version == 3 {
			writeVersion3Overrides(t, other.Database)
		}
		db, err := sql.Open("sqlite", store.DatabaseURI(other.Database))
		if err != nil {
			t.Fatal(err)
		}
		db.SetMaxOpenConns(1)
		r.damage(db)
		db.Close()
		damaged := gatewaytest.FileSHA256(t, other.Database)
		if out, code := other.RunOperator(gatewaytest.Binaries.Plain, nil, "migrate"); code == 0 || !strings.Contains(out, r.reason) {
			t.Errorf("%s: migrate exited %d: %s", r.name, code, out)
		}
		if gatewaytest.FileSHA256(t, other.Database) != damaged {
			t.Errorf("%s: a refused migration changed the database", r.name)
		}
	}
	damaged := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, damaged.Database, damaged.ProtectedPolicy(), gatewaytest.SeedOptions{Version: 3})
	corrupt(t, damaged.Database)
	corrupted := gatewaytest.FileSHA256(t, damaged.Database)
	if out, code := damaged.RunOperator(gatewaytest.Binaries.Plain, nil, "migrate"); code == 0 || gatewaytest.FileSHA256(t, damaged.Database) != corrupted {
		t.Errorf("migrate of a corrupted file exited %d and changed it: %s", code, out)
	}
}
