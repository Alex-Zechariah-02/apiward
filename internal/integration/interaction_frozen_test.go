// Migration of a frozen schema version 3 database.

package integration

import (
	"database/sql"
	_ "embed"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// version3SQL is the frozen schema version 3 database, kept literal so a
// digest, constant or stored spelling cannot change with the code.
//
//go:embed testdata/version3.sql
var version3SQL string

// loadVersion3 writes the frozen schema version 3 database to path.
func loadVersion3(t *testing.T, path string) {
	t.Helper()
	if err := store.CreatePrivate(path); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", store.DatabaseURI(path))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	mustExec(t, db, version3SQL, `PRAGMA journal_mode = WAL`)
	// The harness password is random per run, so the frozen hash cannot match it.
	if _, err := db.Exec(`UPDATE administrator SET password = ? WHERE name = ?`, gatewaytest.HarnessHash(), gatewaytest.HarnessAdmin); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

// version3GrantBody is the request whose digest the fixture's active override
// creation names.
const version3GrantBody = `{"type":"exception","control":"permit","operation":"write-a","role":"READER","expires_in_seconds":3600}`

// A schema version 3 database, with overrides in every state, is served only
// after the migrate command. The migration keeps every override and every
// earlier record exactly as stored and produces exactly the schema an
// installation creates; a database held by another process, an interrupted
// migration and damaged or newer databases are left unchanged. Afterwards
// transitions recorded before the migration replay to their receipts, and the
// override whose expiry passed while the database was stored expires at start.
func TestMigrateFromVersionThree(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	loadVersion3(t, e.Database)
	before := map[string][]string{}
	for _, table := range []string{"override", "revision", "base", "candidate", "administrator", "enrolment", "activation", "transition", "deployment"} {
		before[table] = gatewaytest.QueryRows(t, e.Database, `SELECT * FROM `+table+` ORDER BY rowid`)
	}
	identityQuery := `SELECT id, installation, mode, recovery_episode FROM deployment`
	identity := gatewaytest.QueryRows(t, e.Database, identityQuery)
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
	if out, code := e.RunOperator(gatewaytest.Binaries.Fault, []string{"GATEWAY_FAULT=migrate-" + fault.BeforeCommit}, "migrate"); code != fault.ExitCode {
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
		if table == "deployment" {
			// The migration's own commit may advance high_water; the identity stays.
			after = gatewaytest.QueryRows(t, e.Database, identityQuery)
			if !slices.Equal(after, identity) {
				t.Fatalf("deployment identity changed by the migration:\n%v\n%v", identity, after)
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
	if s := e.Status(); s.State != store.ModeNormal || len(s.Overrides) != 0 {
		t.Fatalf("status after migration %+v", s)
	}
	code, replayed, body := revokeOverride(e, harness, 1, "version3-revoke-0001")
	if code != http.StatusOK || replayed.Transition != "admin:harness:version3-revoke-0001" || replayed.Override != 1 || replayed.Disposition != store.OverrideRevoked {
		t.Fatalf("replayed revocation: %d %s", code, body)
	}
	code, replayed, body = e.CreateOverride(harness, version3GrantBody, `"r1"`, "version3-grant-00002")
	if code != http.StatusCreated || replayed.Transition != "admin:harness:version3-grant-00002" || replayed.Override != 4 || replayed.Disposition != "" {
		t.Fatalf("replayed creation: %d %s", code, body)
	}
	e.Stop()
	if list := storedOverrides(t, e.Database); len(list) != 4 || list[3].Status != store.OverrideExpired || list[3].Resolution != "auto-expire:4" {
		t.Fatalf("overrides after the migration %+v", list)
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
		if r.version == 3 {
			loadVersion3(t, other.Database)
		} else {
			gatewaytest.Seed(t, other.Database, other.ProtectedPolicy(), gatewaytest.SeedOptions{Version: r.version})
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
	loadVersion3(t, damaged.Database)
	corrupt(t, damaged.Database)
	corrupted := gatewaytest.FileSHA256(t, damaged.Database)
	if out, code := damaged.RunOperator(gatewaytest.Binaries.Plain, nil, "migrate"); code == 0 || gatewaytest.FileSHA256(t, damaged.Database) != corrupted {
		t.Errorf("migrate of a corrupted file exited %d and changed it: %s", code, out)
	}
}
