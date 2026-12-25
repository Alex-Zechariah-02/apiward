// Operator file checks, digests and exclusive writes.

package operator

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// checkDatabaseFile opens a snapshot with the gateway's settings in rollback
// journal mode, so it is a single self-contained file, and runs the schema
// checks, which include SQLite's quick check; full adds the integrity check,
// which also compares every index with its table.
func checkDatabaseFile(ctx context.Context, path string, full bool) (err error) {
	db, err := store.Connect(ctx, path, store.JournalDelete)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	if full {
		if err := intact(ctx, db); err != nil {
			return fmt.Errorf("integrity check failed: %w", err)
		}
	}
	return store.Verify(ctx, db)
}

// brokenDatabase is the first finding of SQLite's integrity check.
type brokenDatabase struct{ finding string }

func (b *brokenDatabase) Error() string { return b.finding }

// intact runs SQLite's integrity check on db.
func intact(ctx context.Context, db *sql.DB) error {
	var finding string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&finding); err != nil {
		return err
	}
	if finding != "ok" {
		return &brokenDatabase{finding}
	}
	return nil
}

// fileDigest reads a regular file through one handle and returns its
// SHA-256, size and identity, which samePath checks again later.
func fileDigest(path string) (digest string, size int64, info os.FileInfo, err error) {
	// #nosec G304 -- a backup file an operator command names
	file, err := os.Open(path)
	if err != nil {
		return "", 0, nil, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	info, err = file.Stat()
	if err != nil {
		return "", 0, nil, err
	}
	if !info.Mode().IsRegular() {
		return "", 0, nil, fmt.Errorf("%s must be a regular file", path)
	}
	if err := samePath(path, info); err != nil {
		return "", 0, nil, err
	}
	sum := sha256.New()
	size, err = io.Copy(sum, file)
	if err != nil {
		return "", 0, nil, err
	}
	return hex.EncodeToString(sum.Sum(nil)), size, info, nil
}

// samePath refuses when path no longer names the file info describes: a
// link or rename put another file there after it was checked or opened.
func samePath(path string, info os.FileInfo) error {
	now, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(now, info) {
		return fmt.Errorf("%s was replaced while the command used it", path)
	}
	return nil
}

// readBounded reads a file of at most limit bytes and refuses a larger one.
func readBounded(path string, limit int64) (data []byte, err error) {
	// #nosec G304 -- a file an operator command names, read bounded
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	data, err = io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, nil
}

func writeNewFile(path string, value any) (err error) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer func() {
		if rmErr := os.Remove(tmp); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			err = errors.Join(err, rmErr)
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		return errors.Join(err, file.Close())
	}
	_, err = file.Write(append(data, '\n'))
	if err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	if err := filecheck.Place(tmp, path); err != nil {
		return err
	}
	if err := filecheck.SyncDir(dir); err != nil {
		// A file of a failed call would stop the next one.
		return errors.Join(err, os.Remove(path))
	}
	return nil
}

// companionFiles is the one place the operator names a database's SQLite
// companion files: the label it prints and the suffix SQLite gives the file.
func companionFiles() []struct {
	name   string
	suffix string
} {
	return []struct {
		name   string
		suffix string
	}{
		{"WAL", "-wal"},
		{"SHM", "-shm"},
		{"journal", "-journal"},
	}
}

// companions returns path's companion file names in companionFiles order.
func companions(path string) []string {
	paths := make([]string, 0, len(companionFiles()))
	for _, file := range companionFiles() {
		paths = append(paths, path+file.suffix)
	}
	return paths
}
