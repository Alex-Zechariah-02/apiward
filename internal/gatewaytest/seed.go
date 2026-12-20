// A deployment database seeded with test state, and plain SQL reads of its
// values for assertions.

package gatewaytest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/session"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// Seeding writes test state directly with the production schema. It stands in
// for the installation, enrolment and publication steps that dedicated tests
// exercise through the real commands and Admin API.

// The harness administrator holds every permission. Its password exists only
// in this test process.
const HarnessAdmin = "harness"

// HarnessPassword is the harness administrator's password, random per run.
var HarnessPassword = "harness-" + session.NewToken()

// SeedOptions vary a seed: the mode and clock high-water mark, a provisional
// revision with its deadline, and the schema version.
type SeedOptions struct {
	Mode        string
	HighWater   time.Time
	Provisional *policy.Policy
	Deadline    time.Time
	Version     int // database schema version; default the current one
}

// Seed creates a disposable database whose confirmed revision 1 is policy,
// with the harness administrator enrolled.
func Seed(t testing.TB, path string, policy policy.Policy, opts SeedOptions) {
	t.Helper()
	if opts.Mode == "" {
		// The deployment row requires one of the three modes; a seed starts normal.
		opts.Mode = store.ModeNormal
	}
	if opts.HighWater.IsZero() {
		opts.HighWater = time.Now()
	}
	var episode any
	if opts.Mode == store.ModeRecovery {
		episode = randomID(16)
	}
	// As the gateway does, so the file and the log SQLite creates beside it
	// are private (store.CheckPrivate).
	if err := store.CreatePrivate(path); err != nil {
		t.Fatal(err)
	}
	// A failed seed removes the database files, so the path can be retried.
	seeded := false
	defer func() {
		if seeded {
			return
		}
		for _, file := range []string{path, path + "-wal", path + "-shm"} {
			if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Errorf("removing failed seed file %s: %v", file, err)
			}
		}
	}()
	db, err := sql.Open("sqlite", store.DatabaseURI(path)+"?_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("closing the seed database: %v", err)
		}
	}()
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if opts.Version == 0 {
		// The current schema, so a seed has every table the gateway and the tests read.
		opts.Version = store.DatabaseVersion
	}
	if err := store.ApplyMigrations(ctx, tx, 0, opts.Version); err != nil {
		t.Fatal(err)
	}

	type statement struct {
		query string
		args  []any
	}
	baseArgs, err := revisionArgs(policy)
	if err != nil {
		t.Fatal(err)
	}
	statements := []statement{
		{`INSERT INTO deployment (id, installation, mode, recovery_episode, high_water) VALUES (1, ?, ?, ?, ?)`,
			// Sixteen bytes fill the 32 characters the installation and episode columns require.
			[]any{randomID(16), opts.Mode, episode, opts.HighWater.UnixMilli()}},
		{`INSERT INTO revision (id, parent, origin, document, checksum, actor, created_at) VALUES (1, NULL, 'genesis', ?, ?, 'seed', ?)`, baseArgs},
		{`INSERT INTO base (id, confirmed, provisional, deadline) VALUES (1, 1, NULL, NULL)`, nil},
		{`INSERT INTO administrator (name, permissions, password, status, credential, updated_at) VALUES (?, ?, ?, 'active', 1, ?)`, []any{HarnessAdmin, store.PermAll, HarnessHash(), time.Now().UnixMilli()}},
	}
	// A provisional revision 2 comes from candidate 1 and has the activation
	// record the schema requires, with revision 1 as its rollback target.
	// Schema version 1 had no activation record.
	if opts.Provisional != nil {
		deadline := opts.Deadline.UnixMilli()
		activated := time.Now().UnixMilli()
		if activated >= deadline {
			// An expired activation was necessarily activated before its deadline.
			activated = deadline - 1
		}
		candidateArgs, err := revisionArgs(*opts.Provisional)
		if err != nil {
			t.Fatal(err)
		}
		provisionalArgs, err := revisionArgs(*opts.Provisional)
		if err != nil {
			t.Fatal(err)
		}
		statements = append(statements,
			statement{`INSERT INTO candidate (id, parent, document, checksum, deny_all, status, actor, created_at) VALUES (1, 1, ?, ?, 0, 'established', 'seed', ?)`, candidateArgs},
			statement{`INSERT INTO revision (id, parent, origin, document, checksum, actor, created_at) VALUES (2, 1, 'publish', ?, ?, 'seed', ?)`, provisionalArgs},
		)
		if opts.Version > 1 {
			statements = append(statements, statement{
				`INSERT INTO activation (revision, candidate, rollback_target, deadline, activated_at, actor) VALUES (2, 1, 1, ?, ?, 'seed')`,
				[]any{deadline, activated}})
		}
		statements = append(statements, statement{`UPDATE base SET provisional = 2, deadline = ? WHERE id = 1`, []any{deadline}})
	}
	for _, s := range statements {
		if _, err := tx.ExecContext(ctx, s.query, s.args...); err != nil {
			t.Fatalf("seeding database: %v", err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	seeded = true
}

func revisionArgs(p policy.Policy) ([]any, error) {
	document, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return []any{document, store.DocumentChecksum(document), time.Now().UnixMilli()}, nil
}

// Inspect opens a stopped gateway's database for assertions.
func Inspect(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", store.DatabaseURI(path)+"?_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("closing the inspected database: %v", err)
		}
	})
	return db
}

// QueryInt runs one query against a stopped gateway's database and closes it
// again, so the next gateway start can take its exclusive lock.
func QueryInt(t *testing.T, path, query string, args ...any) int {
	t.Helper()
	db, err := sql.Open("sqlite", store.DatabaseURI(path))
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuery(t, db)
	return Count(t, db, query, args...)
}

// QueryString is QueryInt for a text result.
func QueryString(t *testing.T, path, query string, args ...any) string {
	t.Helper()
	db, err := sql.Open("sqlite", store.DatabaseURI(path))
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuery(t, db)
	var s sql.NullString
	if err := db.QueryRow(query, args...).Scan(&s); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return s.String
}

// QueryRows runs one query against a stopped gateway's database and returns
// every result row in Go syntax, so rows compare exactly, NULL included.
func QueryRows(t *testing.T, path, query string) []string {
	t.Helper()
	db, err := sql.Open("sqlite", store.DatabaseURI(path))
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuery(t, db)
	rows, err := db.Query(query)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			t.Errorf("closing the query rows: %v", err)
		}
	}()
	columns, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var list []string
	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err := rows.Scan(pointers...); err != nil {
			t.Fatal(err)
		}
		list = append(list, fmt.Sprintf("%#v", values))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return list
}

// Count runs a query whose one result is a count.
func Count(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// randomID is n random bytes in hex.
func randomID(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// AssertDeploymentFree fails unless the next owner of database can take its
// deployment lock and open it: an open alone succeeds while another process
// still holds the lock.
func AssertDeploymentFree(t testing.TB, database string) {
	t.Helper()
	lock, err := store.LockDeployment(database)
	if err != nil {
		t.Fatalf("the deployment lock is still held: %v", err)
	}
	defer func() {
		if err := lock.Close(); err != nil {
			t.Errorf("closing the deployment lock: %v", err)
		}
	}()
	st, err := store.OpenStore(t.Context(), database)
	if err != nil {
		t.Fatalf("the database is still held: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("closing the checked database: %v", err)
	}
}

// closeQuery closes a query database before the helper returns, so the next
// gateway start in the same test can take its exclusive lock; a close
// failure fails the test.
func closeQuery(t *testing.T, db *sql.DB) {
	t.Helper()
	if err := db.Close(); err != nil {
		t.Errorf("closing the query database: %v", err)
	}
}
