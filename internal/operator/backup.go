// Operator backup command and backup manifest.

package operator

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// backupManifest describes a backup file. Its checksum detects a damaged or
// altered copy; it does not prove who made the backup.
type backupManifest struct {
	Format        string    `json:"format"`
	Installation  string    `json:"installation"`
	SchemaVersion int       `json:"schema_version"`
	Mode          string    `json:"mode"`
	Revision      int64     `json:"confirmed_revision"`
	CreatedAt     time.Time `json:"created_at"`
	SHA256        string    `json:"sha256"`
	Bytes         int64     `json:"bytes"`
}

// backupKind is the audit record of a written backup, also when a retry records it again.
const backupKind = "operator.backup"

const partialSuffix = ".partial"

var errBackupExists = errors.New("a backup never replaces a file")

func manifestPath(backup string) string { return backup + ".manifest.json" }

// runBackup writes a consistent snapshot with VACUUM INTO, which reads the
// database through SQLite and so includes changes still in the WAL. The
// snapshot is verified before it gets its final name, so an interrupted or
// failed backup never looks complete. A complete output whose audit record
// was lost is recorded again instead of replaced, but only while it still
// equals a snapshot taken now. Every gateway start changes the database, so a
// file from before one is refused.
func runBackup(o *operatorContext, flags map[string]string) (code int, err error) {
	output := flags["output"]
	if output == "" {
		return 1, errors.New("--output is required")
	}
	outputFound, err := present(output)
	if err != nil {
		return 1, err
	}
	manifestFound, err := present(manifestPath(output))
	if err != nil {
		return 1, err
	}
	retry := false
	var existingManifest backupManifest
	var existingSum string
	var existingInfo os.FileInfo
	if outputFound && manifestFound {
		exists := fmt.Errorf("%s already exists; %w", output, errBackupExists)
		manifest, err := backupChecks(output)
		if err != nil {
			return 1, exists
		}
		sum, size, info, err := fileDigest(output)
		if err != nil || sum != manifest.SHA256 || size != manifest.Bytes {
			return 1, exists
		}
		retry = true
		existingManifest = manifest
		existingSum = sum
		existingInfo = info
	}
	st, err := store.OpenStore(o.ctx, o.config.Database)
	if err != nil {
		return 1, err
	}
	defer func() {
		if closeErr := st.Close(); closeErr != nil {
			code, err = 1, errors.Join(err, closeErr)
		}
	}()
	if err := o.openAudit(); err != nil {
		return 1, err
	}
	a, err := st.Load(o.ctx)
	if err != nil {
		return 1, err
	}

	// A backup the audit log cannot record is deleted again: refuse it before
	// the copy instead of after.
	if o.audit.Failed() {
		return 1, errors.New("the audit log cannot record a backup now; nothing was copied")
	}
	if retry && existingManifest.Installation != a.Installation {
		return 1, fmt.Errorf("%s already exists; %w", output, errBackupExists)
	}
	partial := output + partialSuffix
	if manifestFound && !retry {
		return 1, errors.New("the backup manifest already exists")
	}
	// A backup interrupted after it took its final name has no manifest yet:
	// a retry removes it once it verifies as this installation's database.
	if outputFound && !retry {
		if err := removeStagedDatabase(o.ctx, output, a.Installation); err != nil {
			return 1, fmt.Errorf("%s already exists; a backup never replaces a file (%w)", output, err)
		}
	}
	if retry {
		// A comparison needs no fixed name, so it clears no file of another run.
		partial += "-" + rand.Text()
	} else if err := removeStagedDatabase(o.ctx, partial, a.Installation); err != nil {
		return 1, err
	}
	if err := store.CreatePrivate(partial); err != nil {
		return 1, err
	}
	defer func() {
		if cleanup := removeFiles(partial); cleanup != nil {
			code, err = 1, errors.Join(err, cleanup)
		}
	}()
	created, err := os.Lstat(partial)
	if err != nil {
		return 1, err
	}
	if err := st.Snapshot(o.ctx, partial); err != nil {
		return 1, fmt.Errorf("writing snapshot: %w", err)
	}
	fault.CrashPoint("backup-before-verify")
	if err := checkDatabaseFile(o.ctx, partial, true); err != nil {
		return 1, fmt.Errorf("verifying snapshot: %w", err)
	}
	// SQLite opens files by name: the verified file must still be the one
	// this command created.
	if err := samePath(partial, created); err != nil {
		return 1, err
	}
	if retry {
		sum, _, _, err := fileDigest(partial)
		if err != nil {
			return 1, err
		}
		if sum != existingSum {
			return 1, fmt.Errorf("%s already exists and holds the database as it was at %s; %w: choose another output name",
				output, existingManifest.CreatedAt.Format(time.RFC3339), errBackupExists)
		}
		// Restore refuses a manifest that names another authority.
		if existingManifest.Mode != a.Mode || existingManifest.Revision != a.Confirmed {
			return 1, fmt.Errorf("%s already exists and its manifest does not match it; %w: choose another output name", output, errBackupExists)
		}
		if err := samePath(output, existingInfo); err != nil {
			return 1, err
		}
		if err := filecheck.SyncDir(filepath.Dir(output)); err != nil {
			return 1, fmt.Errorf("syncing the backup's directory: %w", err)
		}
		if err := o.record(audit.Event{Kind: backupKind, File: filepath.Base(output), Revision: existingManifest.Revision}); err != nil {
			return 1, err
		}
		fmt.Printf("backup %s written (revision %d, sha256 %s)\n", output, existingManifest.Revision, existingSum)
		return 0, nil
	}
	if err := filecheck.Place(partial, output); err != nil {
		return 1, err
	}
	complete := false
	defer func() {
		if complete {
			return
		}
		if cleanup := removeFiles(output); cleanup != nil {
			code, err = 1, errors.Join(err, cleanup)
		}
	}()
	sum, size, linked, err := fileDigest(output)
	if err != nil {
		return 1, err
	}
	if !os.SameFile(linked, created) {
		return 1, fmt.Errorf("%s was replaced while the command used it", output)
	}
	manifest := backupManifest{
		Format:        backupFormat,
		Installation:  a.Installation,
		SchemaVersion: store.DatabaseVersion,
		Mode:          a.Mode,
		Revision:      a.Confirmed,
		CreatedAt:     time.Now().UTC(),
		SHA256:        sum,
		Bytes:         size,
	}
	if err := writeNewFile(manifestPath(output), manifest); err != nil {
		return 1, err
	}
	defer func() {
		if complete {
			return
		}
		if cleanup := removeFiles(manifestPath(output)); cleanup != nil {
			code, err = 1, errors.Join(err, cleanup)
		}
	}()
	if err := filecheck.SyncDir(filepath.Dir(output)); err != nil {
		return 1, fmt.Errorf("syncing the backup's directory: %w", err)
	}
	if err := o.record(audit.Event{Kind: backupKind, File: filepath.Base(output), Revision: a.Confirmed}); err != nil {
		return 1, err
	}
	complete = true
	fmt.Printf("backup %s written (revision %d, sha256 %s)\n", output, a.Confirmed, sum)
	return 0, nil
}
