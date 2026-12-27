// Applying the schema migrations and verifying the schema. The schema is
// compared by structure and by normalised definition text, so the same
// schema written with other quoting or spacing (as another SQLite version
// may store it after ALTER TABLE ... RENAME) still matches.

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"unicode"
)

// CheckDatabaseSchema compares the database schema with the one the
// migrations up to version create.
func CheckDatabaseSchema(ctx context.Context, db *sql.DB, version int) error {
	return checkSchema(ctx, db, version)
}

// checkSchema compares the schema q sees, a connection or a transaction, with
// the reference one, naming the first object that differs.
func checkSchema(ctx context.Context, q querier, version int) error {
	actual, err := schemaObjects(ctx, q)
	if err != nil {
		return fmt.Errorf("%w: reading schema: %w", ErrUnavailable, err)
	}
	expected, err := referenceObjects(ctx, version)
	if err != nil {
		return fmt.Errorf("building reference schema: %w", err)
	}
	names := slices.Collect(maps.Keys(actual))
	for name := range expected {
		if _, found := actual[name]; !found {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		if actual[name] != expected[name] {
			return &schemaDifference{version: version, object: name}
		}
	}
	return nil
}

type schemaDifference struct {
	version int
	object  string
}

func (e *schemaDifference) Error() string {
	return fmt.Sprintf("%s: database schema differs from version %d at %s", ErrUnavailable, e.version, e.object)
}

func (e *schemaDifference) Unwrap() error {
	return ErrUnavailable
}

// ApplyMigrations applies the migrations after schema version from up to
// version to, and records the new version.
func ApplyMigrations(ctx context.Context, tx *sql.Tx, from, to int) error {
	list := migrations()
	if from < 0 || from > to || to > len(list) {
		return fmt.Errorf("no migrations from schema version %d to %d", from, to)
	}
	for _, migration := range list[from:to] {
		if _, err := tx.ExecContext(ctx, migration); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", to))
	return err
}

// structure lists, per kind of schema object, the pragma rows that describe
// it beyond its definition text: columns, foreign keys and indexes of a
// table, columns of an index.
func structure(kind string) []string {
	switch kind {
	case "table":
		return []string{
			"SELECT cid, name, type, \"notnull\", coalesce(dflt_value, ''), pk, hidden FROM pragma_table_xinfo(?) ORDER BY cid",
			"SELECT id, seq, \"table\", \"from\", coalesce(\"to\", ''), on_update, on_delete, \"match\" FROM pragma_foreign_key_list(?) ORDER BY id, seq",
			"SELECT name, \"unique\", origin, partial FROM pragma_index_list(?) ORDER BY name",
		}
	case "index":
		return []string{
			"SELECT seqno, cid, coalesce(name, ''), \"desc\", coll, key FROM pragma_index_xinfo(?) ORDER BY seqno",
		}
	}
	return nil
}

// schemaObjects describes every table, index and trigger, keyed by kind and
// name: its normalised definition and its structure rows.
func schemaObjects(ctx context.Context, q querier) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT type, name, tbl_name, coalesce(sql, '') FROM sqlite_schema ORDER BY type, name`)
	if err != nil {
		return nil, err
	}
	type object struct{ kind, name, table, definition string }
	var list []object
	for rows.Next() {
		var o object
		if err := rows.Scan(&o.kind, &o.name, &o.table, &o.definition); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		list = append(list, o)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	objects := make(map[string]string, len(list))
	for _, o := range list {
		var text strings.Builder
		fmt.Fprintf(&text, "%s %s\n", o.table, normalise(o.definition))
		for _, query := range structure(o.kind) {
			if err := describe(ctx, q, query, o.name, &text); err != nil {
				return nil, err
			}
		}
		objects[o.kind+" "+o.name] = text.String()
	}
	return objects, nil
}

func describe(ctx context.Context, q querier, query, name string, text *strings.Builder) (err error) {
	rows, err := q.QueryContext(ctx, query, name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	columns, err := rows.Columns()
	if err != nil {
		return err
	}
	values := make([]any, len(columns))
	pointers := make([]any, len(columns))
	for i := range values {
		pointers[i] = &values[i]
	}
	for rows.Next() {
		if err := rows.Scan(pointers...); err != nil {
			return err
		}
		fmt.Fprintf(text, "%v\n", values)
	}
	return rows.Err()
}

// normalise drops identifier quotes and the spacing SQLite keeps verbatim
// outside string literals: runs of white space become one space, and a
// space beside punctuation goes. A single-quoted literal (” inside it is a
// quote) is copied as written.
func normalise(definition string) string {
	var out strings.Builder
	var last rune
	literal, space := false, false
	for _, r := range definition {
		switch {
		case literal:
			literal = r != '\''
		case r == '"' || r == '`':
			continue
		case unicode.IsSpace(r):
			space = true
			continue
		default:
			if space && out.Len() > 0 && word(last) && word(r) {
				out.WriteByte(' ')
			}
			space, literal = false, r == '\''
		}
		out.WriteRune(r)
		last = r
	}
	return out.String()
}

// word reports whether r is part of a word, so a space between two such
// runes separates two words and is kept.
func word(r rune) bool {
	return r == '_' || r == '\'' || r == '$' || r == '%' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// references keeps what referenceObjects built, by version: the migrations are
// constant, and callers only read it.
var references = struct {
	sync.Mutex
	built map[int]map[string]string
}{built: map[int]map[string]string{}}

// referenceObjects describes the schema of the migrations up to version.
func referenceObjects(ctx context.Context, version int) (map[string]string, error) {
	references.Lock()
	defer references.Unlock()
	if objects, found := references.built[version]; found {
		return objects, nil
	}
	objects, err := buildReference(ctx, version)
	if err != nil {
		return nil, err
	}
	references.built[version] = objects
	return objects, nil
}

// buildReference applies the migrations up to version to an empty in-memory
// database and describes its schema.
func buildReference(ctx context.Context, version int) (objects map[string]string, err error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	// One connection: every further connection to :memory: would be another,
	// empty database.
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := ApplyMigrations(ctx, tx, 0, version); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return schemaObjects(ctx, db)
}
