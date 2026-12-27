// Schema checks: the version is the number of migrations, and the schema
// comparison ignores quoting and spacing but names a real difference.

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func TestDatabaseVersion(t *testing.T) {
	if DatabaseVersion != len(migrations()) {
		t.Fatalf("DatabaseVersion %d, %d migrations", DatabaseVersion, len(migrations()))
	}
	if err := ApplyMigrations(context.Background(), nil, 0, len(migrations())+1); err == nil {
		t.Fatal("migrations past the last one were not refused")
	}
}

func memory(t *testing.T, rewrite func(string) string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	for _, migration := range migrations() {
		if _, err := db.Exec(rewrite(migration)); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func TestSchemaComparison(t *testing.T) {
	ctx := context.Background()
	respaced := memory(t, func(s string) string {
		s = strings.ReplaceAll(s, "\n\t", "\n    ")
		s = strings.ReplaceAll(s, " (", "(")
		return strings.ReplaceAll(s, "CREATE TABLE deployment", `CREATE TABLE "deployment"`)
	})
	if err := checkSchema(ctx, respaced, DatabaseVersion); err != nil {
		t.Fatalf("the same schema written differently: %v", err)
	}
	widened := memory(t, func(s string) string {
		return strings.Replace(s, "name TEXT PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 64)", "name TEXT PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 65)", 1)
	})
	err := checkSchema(ctx, widened, DatabaseVersion)
	var difference *schemaDifference
	if !errors.Is(err, ErrUnavailable) || !errors.As(err, &difference) || difference.object != "table administrator" {
		t.Fatalf("a changed constraint: %v", err)
	}
}

// The reference schema is kept per version, so one version never stands in for
// another, and a build that failed is made again.
func TestReferenceSchema(t *testing.T) {
	const old = 3 // a version that no other test compares with
	t.Cleanup(func() { delete(references.built, old) })
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := referenceObjects(cancelled, old); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled build: %v, want %v", err, context.Canceled)
	}
	if objects, err := referenceObjects(t.Context(), old); err != nil || len(objects) == 0 {
		t.Fatalf("the build after a cancelled one holds %d objects: %v", len(objects), err)
	}
	latest := memory(t, func(s string) string { return s })
	for range 2 {
		var difference *schemaDifference
		if err := checkSchema(t.Context(), latest, old); !errors.As(err, &difference) || difference.version != old {
			t.Fatalf("the latest schema passed as version %d: %v", old, err)
		}
		if err := checkSchema(t.Context(), latest, DatabaseVersion); err != nil {
			t.Fatalf("the latest schema: %v", err)
		}
	}
}

// The stored lengths are the lengths validation accepts, so a value that
// passes validation is never refused by the database.
func TestSchemaBounds(t *testing.T) {
	t.Parallel()
	db := memory(t, func(s string) string { return s })
	for _, tc := range []struct {
		table, length string
		want          int
	}{
		{"revision", "length(document)", policy.MaxPolicyBytes},
		{"candidate", "length(document)", policy.MaxPolicyBytes},
		{"administrator", "length(name)", policy.MaxIDLength},
		{"enrolment", "length(administrator)", policy.MaxIDLength},
		{"override", "length(operation)", policy.MaxIDLength},
		{"override", "length(role)", policy.MaxIDLength},
		{"blocked_account", "length(subject)", policy.MaxSubjectLength},
	} {
		var definition string
		if err := db.QueryRowContext(t.Context(), "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = ?", tc.table).Scan(&definition); err != nil {
			t.Fatalf("%s: %v", tc.table, err)
		}
		if check := fmt.Sprintf("%s BETWEEN 1 AND %d)", tc.length, tc.want); !strings.Contains(definition, check) {
			t.Errorf("table %s does not hold %q: %s", tc.table, check, definition)
		}
	}
}

// open returns a store with a confirmed base revision, so rows that
// reference the base can be committed.
func open(t *testing.T) *DB {
	t.Helper()
	st := bootstrap(t)
	document := []byte(`{"schema_version":4,"profile":"core"}`)
	if _, err := st.db.ExecContext(t.Context(), `
		INSERT INTO revision (id, origin, document, checksum, actor, created_at)
		VALUES (1, 'genesis', ?, ?, 'test', ?)`,
		document, DocumentChecksum(document), time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(t.Context(), `UPDATE base SET confirmed = 1 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	return st
}

// Every override target the store accepts is built by policy.Target, and the
// schema CHECK requires the same spelling: a permit's target carries its
// role, a rate's or an operation's does not.
func TestOverrideTargetMatchesSchema(t *testing.T) {
	t.Parallel()
	st := open(t)
	ctx := t.Context()
	now := time.Now().UTC()
	record := TransitionRecord{Kind: KindCreate, Actor: "test", Target: "override", Digest: "d"}
	for _, o := range []Override{
		{ID: 1, Type: OverrideException, Control: ControlPermit, Operation: "write-a", Role: "READER",
			Target: policy.Target(ControlPermit, policy.PermitKey("READER", "write-a")),
			Base:   1, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Actor: "test"},
		{ID: 2, Type: OverrideException, Control: ControlRate, Operation: "write-a", Count: 9,
			Target: policy.Target(ControlRate, "write-a"),
			Base:   1, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Actor: "test"},
		{ID: 3, Type: OverrideContainment, Control: ControlOperation, Operation: "write-a",
			Target: policy.Target(ControlOperation, "write-a"),
			Base:   1, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Actor: "test"},
	} {
		record.ID = "create:" + o.Control
		if err := st.CommitOverride(ctx, record, o, now); err != nil {
			t.Fatalf("%s override: %v", o.Control, err)
		}
	}
	record.ID = "create:misspelled"
	misspelled := Override{
		ID: 4, Type: OverrideException, Control: ControlPermit, Operation: "write-a", Role: "READER",
		Target: policy.Target(ControlOperation, "READER"),
		Base:   1, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Actor: "test",
	}
	if err := st.CommitOverride(ctx, record, misspelled, now); err == nil {
		t.Fatal("a permit target spelled operation:role passed the CHECK")
	}
}

// Quoting and spacing are ignored outside SQL string literals only: a
// literal that differs in spacing or quotes is a real difference.
func TestNormaliseKeepsLiterals(t *testing.T) {
	if normalise("CREATE TABLE \"t\" (a  INT)") != normalise("CREATE TABLE t (a INT)") {
		t.Error("identifier quotes or spacing outside literals changed the schema")
	}
	for _, pair := range [][2]string{
		{"CHECK (s IN ('a  b'))", "CHECK (s IN ('a b'))"},
		{"DEFAULT 'say \"hi\"'", "DEFAULT 'say hi'"},
		{"DEFAULT 'it''s  x'", "DEFAULT 'it''s x'"},
	} {
		if normalise(pair[0]) == normalise(pair[1]) {
			t.Errorf("%s and %s compare equal", pair[0], pair[1])
		}
	}
}
