// Restore's checks before anything is replaced: the backup against its
// manifest and integrity checks, and the live database it would replace.

package operator

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// maxManifestBytes bounds the manifest read: one written by backup is under
// 1 KiB, so 64 KiB refuses only a file that is not one.
const maxManifestBytes = 64 << 10

var errLiveInspect = errors.New("the live database cannot be inspected")

// checkBackup verifies the backup against its manifest and runs the database
// checks on it without changing it. It returns the manifest and the identity
// of the file it checked.
func checkBackup(ctx context.Context, backup string) (backupManifest, os.FileInfo, error) {
	manifest, err := backupChecks(backup)
	if err != nil {
		return manifest, nil, err
	}
	sum, size, info, err := fileDigest(backup)
	if err != nil {
		return manifest, nil, err
	}
	if sum != manifest.SHA256 || size != manifest.Bytes {
		return manifest, nil, errors.New("the backup does not match its manifest checksum")
	}
	return manifest, info, checkBackupDatabase(ctx, backup, manifest)
}

// backupChecks reads and checks the backup's manifest.
func backupChecks(backup string) (backupManifest, error) {
	var manifest backupManifest
	data, err := readBounded(manifestPath(backup), maxManifestBytes)
	if err != nil {
		return manifest, fmt.Errorf("reading the backup manifest: %w", err)
	}
	if err := policy.DecodeStrict(data, &manifest); err != nil || manifest.Format != backupFormat {
		return manifest, errors.New("the backup manifest is not a gateway backup manifest")
	}
	if manifest.SchemaVersion != store.DatabaseVersion {
		return manifest, fmt.Errorf("the backup has schema version %d, this gateway needs %d", manifest.SchemaVersion, store.DatabaseVersion)
	}
	return manifest, nil
}

// checkBackupDatabase runs the integrity and schema checks on the backup and
// compares its authority with the manifest.
func checkBackupDatabase(ctx context.Context, backup string, manifest backupManifest) (err error) {
	db, err := sql.Open("sqlite", store.DatabaseURI(backup)+"?mode=ro&_pragma=foreign_keys(ON)")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	// One connection at a time, so no two checks touch the backup file together.
	db.SetMaxOpenConns(1)
	var check string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&check); err != nil || check != "ok" {
		return fmt.Errorf("the backup fails the integrity check: %w %s", err, check)
	}
	if err := store.Verify(ctx, db); err != nil {
		return fmt.Errorf("the backup is not usable: %w", err)
	}
	var installation, mode string
	var revision int64
	if err := db.QueryRowContext(ctx, "SELECT d.installation, d.mode, coalesce(b.confirmed, 0) FROM deployment d, base b WHERE d.id = 1 AND b.id = 1").Scan(&installation, &mode, &revision); err != nil {
		return err
	}
	if installation != manifest.Installation || mode != manifest.Mode || revision != manifest.Revision {
		return errors.New("the backup authority does not match its manifest")
	}
	return nil
}

// checkLive refuses to replace a live database that belongs to another
// installation, whose installation cannot be read, or that still has
// write-ahead log or rollback journal files beside it, which would be applied
// to the restored file. The deployment lock already refuses a database in use.
func checkLive(ctx context.Context, live, installation string) error {
	_, err := os.Stat(live)
	missing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !missing {
		return fmt.Errorf("%w (%w); move it aside before restoring", errLiveInspect, err)
	}
	if !missing {
		// Opening and closing the store folds a write-ahead log a stopped
		// gateway left back into the database; unavailable authority is
		// checked below.
		st, err := store.OpenStore(ctx, live)
		if err == nil {
			err = st.Close()
		}
		if err != nil && !errors.Is(err, store.ErrUnavailable) {
			return err
		}
	}
	// A leftover rollback journal is a hot journal SQLite would roll back into
	// the promoted database on its first open.
	for _, companion := range []string{live + "-wal", live + "-shm", live + "-journal"} {
		found, err := present(companion)
		if err != nil {
			return err
		}
		if found {
			return fmt.Errorf("%s exists; move the live database and its companion files aside before restoring", companion)
		}
	}
	if missing {
		return nil
	}
	current, err := liveInstallation(ctx, live)
	if err != nil {
		return fmt.Errorf("the live database's installation cannot be read (%w); move the live database aside before restoring", err)
	}
	if current != installation {
		return fmt.Errorf("the backup belongs to installation %s, the live database to %s", installation, current)
	}
	return nil
}

// liveInstallation reads the installation straight from the live database,
// so one whose authority does not load is still checked. immutable opens it
// without locks or companion files: the deployment lock is held and the
// companions were refused above.
func liveInstallation(ctx context.Context, live string) (installation string, err error) {
	db, err := sql.Open("sqlite", store.DatabaseURI(live)+"?mode=ro&immutable=1")
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	db.SetMaxOpenConns(1)
	err = db.QueryRowContext(ctx, "SELECT installation FROM deployment WHERE id = 1").Scan(&installation)
	return installation, err
}
