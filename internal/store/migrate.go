// Offline migration of older databases.

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// OpenForMigration opens a database at an earlier schema version and returns
// it with that version. A database whose schema is not exactly its version's,
// or a version 1 database with a provisional base, which has no activation
// record to migrate, is refused unchanged.
func OpenForMigration(ctx context.Context, path string) (*DB, int, error) {
	info, err := os.Stat(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, 0, fmt.Errorf("database %q: %w", path, err)
	}
	if err != nil || info.Size() == 0 {
		return nil, 0, fmt.Errorf("database %q missing or empty", path)
	}
	db, err := Connect(ctx, path, JournalWAL)
	if err != nil {
		return nil, 0, err
	}
	version, err := migratable(ctx, db)
	if err != nil {
		return nil, version, errors.Join(err, db.Close())
	}
	return &DB{db: db, path: path}, version, nil
}

const vacuumHeadroom = 64 << 20

// vacuumSpace is the free space a VACUUM of a size-byte database needs: a
// copy of the database and a rollback journal of about its size
// (sqlite.org/lang_vacuum.html: "as much as twice the size of the original
// database file"), plus headroom.
func vacuumSpace(size int64) int64 { return 2*size + vacuumHeadroom }

// enableIncrementalVacuum converts an existing database to incremental
// auto-vacuum outside any transaction when PRAGMA auto_vacuum is not 2.
// Before VACUUM rewrites the file, it validates the migration in a rolled-back
// transaction so a damaged database is refused unchanged.
func (s *DB) enableIncrementalVacuum(ctx context.Context, from int) error {
	var mode int
	if err := s.db.QueryRowContext(ctx, "PRAGMA auto_vacuum").Scan(&mode); err != nil {
		return fmt.Errorf("reading auto_vacuum mode: %w", err)
	}
	if mode == 2 {
		return nil
	}
	if err := s.validateMigration(ctx, from); err != nil {
		return err
	}
	folder := ""
	if s.path != "" {
		realPath, err := filepath.EvalSymlinks(s.path)
		if err != nil {
			return fmt.Errorf("resolving database path for auto-vacuum conversion: %w", err)
		}
		info, err := os.Stat(realPath)
		if err != nil {
			return fmt.Errorf("sizing database for auto-vacuum conversion: %w", err)
		}
		folder = filepath.Dir(realPath)
		need := vacuumSpace(info.Size())
		space, err := securitylog.DiskOf(folder)
		if err != nil {
			return fmt.Errorf("checking free space for auto-vacuum conversion: %w", err)
		}
		if err := roomFor(space, need); err != nil {
			return err
		}
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA auto_vacuum = INCREMENTAL"); err != nil {
		return fmt.Errorf("setting auto_vacuum: %w", err)
	}
	if err := s.vacuumIn(ctx, folder); err != nil {
		return fmt.Errorf("vacuuming database for auto-vacuum conversion: %w", err)
	}
	return nil
}

// tempFolder guards SQLite's temporary folder, one setting for the process.
var tempFolder sync.Mutex

// vacuumIn runs VACUUM with its temporary copy of the database in folder, not
// in memory: the copy is as large as the database. The connection then keeps
// its temporary files in memory again.
func (s *DB) vacuumIn(ctx context.Context, folder string) (err error) {
	tempFolder.Lock()
	defer tempFolder.Unlock()
	defer func() {
		_, resetErr := s.db.ExecContext(context.WithoutCancel(ctx), "PRAGMA temp_store_directory = ''; PRAGMA temp_store = MEMORY")
		err = errors.Join(err, resetErr)
	}()
	quoted := "'" + strings.ReplaceAll(folder, "'", "''") + "'"
	if _, err := s.db.ExecContext(ctx, "PRAGMA temp_store = FILE; PRAGMA temp_store_directory = "+quoted); err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "VACUUM")
	return err
}

// roomFor refuses a conversion that needs need bytes on a disk with less
// free space. An unknown reading (-1) does not refuse: the VACUUM then
// reports a full disk itself.
func roomFor(space securitylog.Space, need int64) error {
	if space.Free >= 0 && space.Free < need {
		return fmt.Errorf("insufficient free space for auto-vacuum conversion: need %d bytes, have %d bytes free", need, space.Free)
	}
	return nil
}

func (s *DB) validateMigration(ctx context.Context, from int) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return applyAndCheck(ctx, tx, from)
}

func applyAndCheck(ctx context.Context, tx *sql.Tx, from int) error {
	if err := ApplyMigrations(ctx, tx, from, DatabaseVersion); err != nil {
		return err
	}
	if err := checkSchema(ctx, tx, DatabaseVersion); err != nil {
		return err
	}
	var check string
	if err := tx.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&check); err != nil {
		return fmt.Errorf("integrity check failed: %w %s", err, check)
	}
	if check != "ok" {
		return fmt.Errorf("integrity check failed: %s", check)
	}
	var violations int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM pragma_foreign_key_check").Scan(&violations); err != nil {
		return err
	}
	if violations != 0 {
		return fmt.Errorf("foreign key check failed: %d violations", violations)
	}
	return nil
}

func migratable(ctx context.Context, db *sql.DB) (int, error) {
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return 0, err
	}
	if version < 1 || version >= DatabaseVersion {
		return version, fmt.Errorf("database schema version %d cannot be migrated to %d", version, DatabaseVersion)
	}
	if err := CheckDatabaseSchema(ctx, db, version); err != nil {
		return version, err
	}
	if version >= 2 {
		return version, nil
	}
	var provisional sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT provisional FROM base WHERE id = 1`).Scan(&provisional); err != nil {
		return version, err
	}
	if provisional.Valid {
		return version, errors.New("the database has a provisional base without an activation record; it cannot be migrated")
	}
	return version, nil
}

// Migrate applies the migrations from version to the current one in a single
// transaction with the operator transition, then checks the result. The
// migrated schema is compared with the current one before the commit. A
// database whose migrated content fails the integrity or foreign key check is
// left at its earlier version: the checks run before the commit, so damaged
// rows are refused rather than carried into the new version.
func (s *DB) Migrate(ctx context.Context, from int, t TransitionRecord, now time.Time) error {
	if err := s.enableIncrementalVacuum(ctx, from); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := applyAndCheck(ctx, tx, from); err != nil {
		return err
	}
	if err := insertCommitted(ctx, tx, t, now); err != nil {
		return err
	}
	fault.CrashPoint("migrate-" + fault.BeforeCommit)
	if err := tx.Commit(); err != nil {
		return err
	}
	// The commit happened: a cancel now must not report it as failed.
	return Verify(context.WithoutCancel(ctx), s.db)
}
