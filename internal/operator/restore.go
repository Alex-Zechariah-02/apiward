// Operator restore command: the backup is staged, marked and promoted over
// the live database; the checks before it are in restore_checks.go.

package operator

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

const restoreSuffix = ".restore"

var errUnverifiedStaging = errors.New("unverified staging file")

// runRestore performs a declared historical restore. The backup is copied
// through SQLite into a staging file next to the live database, checked, and
// marked recovery_required there, with all restored authority quarantined,
// before it can become live. Each interruption leaves the original database,
// no database (the gateway stays unavailable) or the marked copy, never an
// unmarked historical database.
func runRestore(o *operatorContext, flags map[string]string) (code int, err error) {
	backup := flags["backup"]
	live := o.config.Database
	if backup == "" {
		return 1, errors.New("--backup is required")
	}
	if filecheck.SameFile(backup, live) {
		return 1, errors.New("the backup cannot be the live database")
	}
	manifest, checked, err := checkBackup(o.ctx, backup)
	if err != nil {
		return 1, err
	}
	if err := checkLive(o.ctx, live, manifest.Installation); err != nil {
		return 1, err
	}
	if err := o.openAudit(); err != nil {
		return 1, err
	}

	staging := live + restoreSuffix
	if err := removeStagedDatabase(o.ctx, staging, manifest.Installation); err != nil {
		return 1, err
	}
	defer func() {
		files := append([]string{staging}, companions(staging)...)
		if cleanup := removeFiles(files...); cleanup != nil {
			code, err = 1, errors.Join(err, cleanup)
		}
	}()
	if err := copyDatabase(o.ctx, backup, staging); err != nil {
		return 1, fmt.Errorf("staging the backup: %w", err)
	}
	// SQLite opened the backup by name: it must still be the file checked.
	if err := samePath(backup, checked); err != nil {
		return 1, err
	}
	// A rewrite in place keeps the file's identity, so the staged copy's own
	// authority must still be the one the manifest describes.
	if err := checkBackupDatabase(o.ctx, staging, manifest); err != nil {
		return 1, fmt.Errorf("the staged copy does not match the backup manifest: %w", err)
	}

	now := time.Now()
	episode := randomHex(16)
	t := store.TransitionRecord{ID: store.IDRestore.ID(episode), Kind: store.KindRestore, Actor: o.actor, Target: filepath.Base(backup), Digest: manifest.SHA256}
	if err := o.record(audit.Event{Kind: audit.TransitionIntent, Transition: t.ID, File: filepath.Base(backup)}); err != nil {
		return 1, err
	}
	if err := markRecovery(o.ctx, staging, t, episode, now); err != nil {
		return 1, o.recordFailed(t.ID, filepath.Base(backup), fmt.Errorf("marking the staged database: %w", err))
	}
	fault.CrashPoint("restore-before-promote")

	retired, err := promote(o.ctx, staging, live, now)
	if err != nil {
		return 1, o.recordFailed(t.ID, filepath.Base(backup), err)
	}
	// Deferred: the restored lists are live from here on, also when a later
	// step fails or the command is canceled.
	defer func() { fmt.Print(lostBlocks(context.WithoutCancel(o.ctx), retired, live, now)) }()
	done := fmt.Sprintf("restored %s as %s in %s mode (episode %s)", backup, live, store.ModeRecovery, episode)
	if retired != "" {
		done += fmt.Sprintf("\nthe replaced database is kept as %s", retired)
	}
	done += "\nnext: enrol an administrator, then confirm a deny-all recovery base"
	// The renamed names must be durable before the restore is recorded done.
	// Promotion has already replaced live; do not record transition.failed,
	// which would contradict startup reconciliation of the promoted database.
	if err := filecheck.SyncDir(filepath.Dir(live)); err != nil {
		return 1, &unrecorded{done: done, err: fmt.Errorf("syncing the live database directory after promotion: %w", err)}
	}
	fault.CrashPoint("restore-after-promote")

	// target names the replaced database's kept copy, so the record says
	// where the earlier state went.
	if err := o.record(audit.Event{Kind: audit.TransitionCommitted, Transition: t.ID, File: filepath.Base(backup), Target: filepath.Base(retired)}); err != nil {
		return 1, &unrecorded{done: done, err: err}
	}
	// The restore is complete. If its audit receipt cannot be recorded here,
	// the gateway records the outcome event again at its next startup.
	timeout := o.config.AuditTimeout
	if timeout <= 0 {
		timeout = audit.AuditDrainWait
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(o.ctx), timeout)
	defer cancel()
	if err := markAudited(ctx, live, t.ID); err != nil {
		fmt.Fprintf(os.Stderr, "the restore's audit receipt step failed (%v); the gateway records a missing receipt at its next startup\n", err)
	}
	fmt.Println(done)
	return 0, nil
}

// promote renames staging over live, unless ctx has ended, and returns the
// name the replaced database is kept as, "" when there was none. On an error
// the live database is back under its own name.
func promote(ctx context.Context, staging, live string, now time.Time) (retired string, err error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	liveDir := filepath.Dir(live)
	_, err = os.Stat(live)
	switch {
	case err == nil:
		retired = fmt.Sprintf("%s.replaced-%s-%s", live, now.UTC().Format("20060102T150405Z"), randomHex(4))
		if err := filecheck.Rename(live, retired); err != nil {
			return "", err
		}
		// Keep the retired name durable before promoting staging over live.
		if err := filecheck.SyncDir(liveDir); err != nil {
			return "", errors.Join(err, filecheck.Rename(retired, live), filecheck.SyncDir(liveDir))
		}
	case !errors.Is(err, fs.ErrNotExist):
		return "", fmt.Errorf("inspecting the live database: %w", err)
	}
	fault.CrashPoint("restore-after-retire")
	if err := filecheck.Rename(staging, live); err != nil {
		if retired != "" {
			err = errors.Join(err, filecheck.Rename(retired, live), filecheck.SyncDir(liveDir))
		}
		return "", err
	}
	return retired, nil
}

// copyDatabase copies a database file through SQLite into a new file.
func copyDatabase(ctx context.Context, source, target string) (err error) {
	db, err := sql.Open("sqlite", store.DatabaseURI(source)+"?mode=ro")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	db.SetMaxOpenConns(1)
	if err := store.CreatePrivate(target); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, "VACUUM INTO ?", target); err != nil {
		return err
	}
	// The source passed the full integrity check and VACUUM INTO rebuilds every
	// index from the rows, so the quick check finds what writing it could damage.
	return checkDatabaseFile(ctx, target, false)
}

func markRecovery(ctx context.Context, path string, t store.TransitionRecord, episode string, now time.Time) error {
	db, err := store.Connect(ctx, path, store.JournalDelete)
	if err != nil {
		return err
	}
	s := store.Adopt(db)
	err = s.DeclareRecovery(ctx, t, episode, now)
	return errors.Join(err, s.Close())
}

// markAudited saves the receipt of transition id in the database at path.
func markAudited(ctx context.Context, path, id string) error {
	st, err := store.OpenStore(ctx, path)
	if err != nil {
		return err
	}
	if err := st.MarkAudited(ctx, id, time.Now()); err != nil {
		return errors.Join(err, st.Close())
	}
	if err := st.Close(); err != nil {
		return fmt.Errorf("the receipt was saved, but the database did not close cleanly: %w", err)
	}
	return nil
}

// present reports whether path exists; a stat error other than absence is
// returned, never read as either answer.
func present(path string) (bool, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func removeFiles(paths ...string) error {
	var joined error
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			joined = errors.Join(joined, err)
		}
	}
	return joined
}

// A retry removes only a verified staging database of this installation, or an
// empty regular file left between CreatePrivate and VACUUM INTO with no
// companion journals. Unknown or damaged files need explicit disposition.
func removeStagedDatabase(ctx context.Context, path, installation string) error {
	for _, target := range append([]string{path}, companions(path)...) {
		if hasManifest, err := present(manifestPath(target)); err != nil {
			return err
		} else if hasManifest {
			return fmt.Errorf("refusing to remove completed backup %s; manifest exists", target)
		}
	}
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return ensureNoCompanions(path)
	}
	if err != nil {
		return err
	}
	if info.Mode().IsRegular() && info.Size() == 0 {
		if err := ensureNoCompanions(path); err != nil {
			return err
		}
		return removeFiles(path)
	}
	db, err := sql.Open("sqlite", store.DatabaseURI(path)+"?mode=ro&_pragma=foreign_keys(ON)")
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(1)
	err = store.Verify(ctx, db)
	var identity string
	if err == nil {
		err = db.QueryRowContext(ctx, "SELECT installation FROM deployment WHERE id = 1").Scan(&identity)
	}
	err = errors.Join(err, db.Close())
	if err != nil || identity != installation {
		return fmt.Errorf("refusing to remove %w %s; move it aside explicitly: %w", errUnverifiedStaging, path, errors.Join(err, errors.New("staging identity must match this installation")))
	}
	return removeFiles(append([]string{path}, companions(path)...)...)
}

func ensureNoCompanions(path string) error {
	for _, companion := range companions(path) {
		found, err := present(companion)
		if err != nil {
			return err
		}
		if found {
			return fmt.Errorf("unverified staging companion %s; move it aside explicitly", companion)
		}
	}
	return nil
}
