// Opening, creating, verifying and loading the store.

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// DatabaseURI keeps literal filename characters out of SQLite's URI options
// and fragment. In particular, a percent escape in a filename is not decoded.
func DatabaseURI(path string) string {
	location := url.URL{Path: filepath.ToSlash(path)}
	return "file:" + location.EscapedPath()
}

// JournalWAL and JournalDelete are the journal modes the gateway uses: WAL
// for the live database, DELETE for a single-file copy (backup, restore).
const (
	JournalWAL    string = "WAL"
	JournalDelete string = "DELETE"
)

// Connect opens the database with the settings every connection must have
// and takes the exclusive lock at once, so a second process fails here rather
// than at its first mutation. SQLite's temporary files stay in memory, so a
// host without a writable temporary folder can prune and copy.
func Connect(ctx context.Context, path, journal string) (*sql.DB, error) {
	// Only a mode name reaches the DSN, so no caller can add other options.
	if journal != JournalWAL && journal != JournalDelete {
		return nil, fmt.Errorf("journal mode %q is not one of [%s %s]", journal, JournalWAL, JournalDelete)
	}
	dsn := DatabaseURI(path) +
		"?_pragma=locking_mode(EXCLUSIVE)" +
		"&_pragma=journal_mode(" + journal + ")" +
		"&_pragma=synchronous(FULL)" +
		"&_pragma=foreign_keys(ON)" +
		"&_pragma=temp_store(MEMORY)" +
		"&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection: the store is the single writer, so no second one competes for the database lock.
	db.SetMaxOpenConns(1)

	if _, err := db.ExecContext(ctx, "BEGIN IMMEDIATE; COMMIT"); err != nil {
		if isBusy(err) {
			return nil, errors.Join(fmt.Errorf("database %q is %w: %w", path, ErrHeld, err), db.Close())
		}
		return nil, errors.Join(fmt.Errorf("%w: opening database: %w", ErrUnavailable, err), db.Close())
	}
	return db, nil
}

func isBusy(err error) bool {
	sqliteErr, ok := errors.AsType[*sqlite.Error](err)
	return ok && sqliteErr.Code()&0xff == sqlite3.SQLITE_BUSY
}

// OpenStore opens an installed database. It never creates one: a missing or
// empty file means no authority exists.
func OpenStore(ctx context.Context, path string) (*DB, error) {
	info, err := os.Stat(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if err != nil || info.Size() == 0 {
		return nil, fmt.Errorf("%w: database %q missing or empty", ErrUnavailable, path)
	}
	if err := CheckPrivate(path); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	db, err := Connect(ctx, path, JournalWAL)
	if err != nil {
		return nil, err
	}
	if err := Verify(ctx, db); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return &DB{db: db, path: path}, nil
}

// Verify refuses a database this build must not trust: foreign keys not
// enforced on the connection, a failed integrity check, another schema
// version, or a schema that differs from what the migrations create.
func Verify(ctx context.Context, db *sql.DB) error {
	var foreignKeys int
	if err := db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		return fmt.Errorf("%w: %w", ErrForeignKeys, err)
	}
	if foreignKeys != 1 {
		return ErrForeignKeys
	}
	var check string
	if err := db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&check); err != nil {
		return fmt.Errorf("%w: integrity check failed: %w %s", ErrUnavailable, err, check)
	}
	if check != "ok" {
		return fmt.Errorf("%w: integrity check failed: %s", ErrUnavailable, check)
	}
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("%w: reading schema version: %w", ErrUnavailable, err)
	}
	if version < DatabaseVersion && version > 0 {
		return fmt.Errorf("%w: database schema version %d, this gateway needs %d (stop the gateway and run its migrate command)", ErrUnavailable, version, DatabaseVersion)
	}
	if version != DatabaseVersion {
		return fmt.Errorf("%w: database schema version %d, this gateway needs %d", ErrUnavailable, version, DatabaseVersion)
	}
	if err := CheckDatabaseSchema(ctx, db, DatabaseVersion); err != nil {
		return err
	}
	// quick_check and integrity_check do not check foreign-key consistency.
	// Enabling enforcement protects new writes, not corrupt existing rows.
	var violations int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM pragma_foreign_key_check").Scan(&violations); err != nil {
		return fmt.Errorf("%w: foreign key check failed: %w", ErrUnavailable, err)
	}
	if violations != 0 {
		return fmt.Errorf("%w: foreign key check failed: %d violations", ErrUnavailable, violations)
	}
	return nil
}

// CreateStore installs a new database at path in bootstrap_locked mode with
// the first administrator's enrolment and the install transition, all in one
// transaction. The file must not exist: installation never replaces a
// database. A failed call removes the file it created, so install can be
// retried; a crash can still leave a file without a schema, which startup and
// install both refuse.
func CreateStore(ctx context.Context, path, installation string, first Enrolment, install TransitionRecord, now time.Time) (*DB, error) {
	if err := CreatePrivate(path); err != nil {
		return nil, err
	}
	db, err := Connect(ctx, path, JournalWAL)
	if err != nil {
		return nil, removeDatabase(path, err)
	}
	if _, err := db.ExecContext(ctx, "PRAGMA auto_vacuum = INCREMENTAL; VACUUM"); err != nil {
		return nil, removeDatabase(path, errors.Join(err, db.Close()))
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, removeDatabase(path, errors.Join(err, db.Close()))
	}
	defer tx.Rollback()

	steps := []struct {
		query string
		args  []any
	}{
		{`INSERT INTO deployment (id, installation, mode, high_water) VALUES (1, ?, ?, ?)`, []any{installation, ModeBootstrap, now.UnixMilli()}},
		{`INSERT INTO base (id) VALUES (1)`, nil},
		{`INSERT INTO enrolment (administrator, secret, permissions, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`,
			[]any{first.Name, first.Secret, first.Permissions, first.ExpiresAt.UnixMilli(), now.UnixMilli()}},
	}
	err = ApplyMigrations(ctx, tx, 0, DatabaseVersion)
	for _, step := range steps {
		if err != nil {
			break
		}
		_, err = tx.ExecContext(ctx, step.query, step.args...)
	}
	if err == nil {
		err = insertCommitted(ctx, tx, install, now)
	}
	if err == nil {
		fault.CrashPoint("install-" + fault.BeforeCommit)
		err = tx.Commit()
	}
	if err == nil {
		// The commit happened: a cancel now must not report it as failed.
		err = Verify(context.WithoutCancel(ctx), db)
	}
	if err != nil {
		// An open transaction keeps the file open, and Windows then refuses its removal.
		if undo := tx.Rollback(); !errors.Is(undo, sql.ErrTxDone) {
			err = errors.Join(err, undo)
		}
		return nil, removeDatabase(path, errors.Join(err, db.Close()))
	}
	return &DB{db: db, path: path}, nil
}

// removeDatabase removes the database file a failed install created, with its
// -wal and -shm files, and returns err with any removal failure joined.
func removeDatabase(path string, err error) error {
	for _, file := range []string{path, path + "-wal", path + "-shm"} {
		if removeErr := os.Remove(file); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			err = errors.Join(err, removeErr)
		}
	}
	return err
}

// CreatePrivate creates an empty database file with mode 0600. Windows uses
// the parent directory DACL; mode bits do not provide confidentiality there.
// It fails if the file exists, so nothing is ever replaced. SQLite
// writes a database or VACUUM INTO output into the empty file it finds.
func CreatePrivate(path string) error {
	// #nosec G304 -- an operator-configured database or backup path
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return file.Close()
}

func (s *DB) Close() error { return s.db.Close() }

// Adopt makes db, an open connection to a deployment database, a store; the
// store's close closes it.
func Adopt(db *sql.DB) *DB { return &DB{db: db} }

// Snapshot writes a consistent copy of the database to path, which must not
// exist yet; cancelling ctx interrupts the copy.
func (s *DB) Snapshot(ctx context.Context, path string) error {
	// No deadline of its own: the caller's context ends the copy, so a large backup is not cut off.
	_, err := s.db.ExecContext(ctx, "VACUUM INTO ?", path)
	return err
}

// querier is what a read needs from a connection or a transaction.
type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// checkActivation requires the provisional base and the one unresolved
// activation record to describe the same revision, deadline and rollback
// target, and fills in the candidate. Any disagreement means the lifecycle
// state cannot be trusted, so nothing is served.
func checkActivation(ctx context.Context, q querier, a *Authority) error {
	var revision, candidate, target, deadline int64
	err := q.QueryRowContext(ctx, `
		SELECT revision, candidate, rollback_target, deadline FROM activation WHERE disposition IS NULL`).
		Scan(&revision, &candidate, &target, &deadline)
	found := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: reading activation: %w", ErrUnavailable, err)
	}
	consistent := found == (a.Provisional != 0)
	if found {
		consistent = consistent &&
			revision == a.Provisional &&
			deadline == a.Deadline.UnixMilli() &&
			target == a.Confirmed
	}
	if !consistent {
		return fmt.Errorf("%w: provisional base and activation record disagree", ErrUnavailable)
	}
	a.Candidate = candidate
	return nil
}
