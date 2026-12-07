// Schema checks: the version is the number of migrations, and the schema
// comparison ignores quoting and spacing but names a real difference.

package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
)

func TestDatabaseVersion(t *testing.T) {
	if DatabaseVersion != len(migrations()) {
		t.Fatalf("DatabaseVersion %d, %d migrations", DatabaseVersion, len(migrations()))
	}
	if err := ApplyMigrations(context.Background(), nil, 0, len(migrations())+1); err == nil {
		t.Fatal("migrations past the last one were not refused")
	}
}

// memory applies the migrations, each changed by rewrite, to a new in-memory
// database.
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
