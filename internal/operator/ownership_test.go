// Ownership tests for operator commands: a command beside another owner of the
// security log refuses before changing any file, including install.

package operator

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestOperatorInstallRefusedWhenLogHeld(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	held := audit.OpenAudit(logPath, audit.Settings{MaxBytes: audit.DefaultAuditBytes, MaxFiles: audit.DefaultAuditFiles, Append: true})
	t.Cleanup(func() { _ = held.Close(context.Background()) })
	if err := held.OpenErr(); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "gateway.json")
	if err := os.WriteFile(cfgPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	idKey := filepath.Join(dir, "identity.pem")
	dbPath := filepath.Join(dir, "other.db")
	cfg := Config{
		Database:      dbPath,
		AuditLog:      logPath,
		AuditMaxBytes: audit.DefaultAuditBytes,
		AuditMaxFiles: audit.DefaultAuditFiles,
		AuditAppend:   true,
		IdentityKey:   idKey,
		Signer:        func() (audit.Signer, error) { return nil, nil },
	}
	code, err := Run("install", cfg, map[string]string{"config": cfgPath, "admin": "ops"})
	if code != 1 || !errors.Is(err, securitylog.ErrHeld) {
		t.Fatalf("install beside held log = (%d, %v), want exit 1 with ErrHeld", code, err)
	}
	if _, statErr := os.Stat(idKey); !os.IsNotExist(statErr) {
		t.Fatalf("install created identity key %s despite held log", idKey)
	}
	if _, statErr := os.Stat(dbPath); !os.IsNotExist(statErr) {
		t.Fatalf("install created database %s despite held log", dbPath)
	}
}

func TestCheckPathsRefusesLockAndArchiveIdentityCollisions(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gateway.json")
	logPath := filepath.Join(dir, "audit.log")
	if err := CheckPaths(cfgPath, Config{
		Database: logPath + ".lock",
		AuditLog: logPath,
	}, "run", nil); err == nil {
		t.Fatal("CheckPaths accepted database equal to audit log lock file")
	}
	archiveDir := filepath.Join(dir, "archive")
	if err := CheckPaths(cfgPath, Config{
		Database:     filepath.Join(archiveDir, ".apiward-archive"),
		AuditLog:     logPath,
		AuditStorage: audit.Storage{Archive: archiveDir},
	}, "run", nil); err == nil {
		t.Fatal("CheckPaths accepted database equal to archive identity file")
	}
}

// The log keeps its files in the live folder while the archive is away, so a
// disk that answers with an error must not refuse the start.
func TestCheckPathsLetsArchiveBeAway(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	denied := filepath.Join(dir, "denied")
	if err := os.MkdirAll(filepath.Join(denied, "archive"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(denied, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(denied, 0o700); err != nil {
			t.Error(err)
		}
	})
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(archive string) error {
		return CheckPaths(filepath.Join(dir, "gateway.json"), Config{
			Database:     filepath.Join(dir, "gateway.db"),
			AuditLog:     filepath.Join(dir, "audit.log"),
			AuditStorage: audit.Storage{Archive: archive},
		}, "run", nil)
	}
	for name, archive := range map[string]string{
		"missing":               filepath.Join(dir, "missing"),
		"file in its path":      filepath.Join(plain, "archive"),
		"permission denied":     filepath.Join(denied, "archive"),
		"refused by the system": filepath.Join(dir, strings.Repeat("a", 300)),
	} {
		if err := check(archive); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	wrong := filepath.Join(dir, "wrong")
	if err := os.MkdirAll(filepath.Join(wrong, ".apiward-archive"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := check(wrong); err == nil {
		t.Error("a folder in place of the archive identity file was accepted")
	}
}

// The log's own files and its rotated files take these names.
func TestCheckPathsRefusesLogNames(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	check := func(database, log string) error {
		return CheckPaths(filepath.Join(dir, "gateway.json"), Config{Database: filepath.Join(dir, database), AuditLog: filepath.Join(dir, log)}, "run", nil)
	}
	if err := check("gateway.db", "audit.log"); err != nil {
		t.Fatalf("distinct names: %v", err)
	}
	if err := check("audit.log.1", "audit.log"); err == nil {
		t.Error("a database with the name of a rotated log file was accepted")
	}
	if err := check("gateway.db", "audit.log.lock"); err == nil {
		t.Error("a log with the name of a lock file was accepted")
	}
}

// The archiver packs and deletes rotated files, so a backup with such a name
// would be lost.
func TestCheckPathsRefusesBackupIntoRotatedName(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := Config{Database: filepath.Join(dir, "gateway.db"), AuditLog: filepath.Join(dir, "audit.log")}
	check := func(path string) error {
		return CheckPaths(filepath.Join(dir, "gateway.json"), cfg, "backup", map[string]string{"output": path})
	}
	for _, name := range []string{"audit.log.1", "audit-2026-12-27T01-02-03.000.log"} {
		if err := check(filepath.Join(dir, name)); err == nil {
			t.Errorf("a backup into %s was accepted", name)
		}
	}
	cfg.AuditStorage.Archive = filepath.Join(dir, "archive")
	if err := check(filepath.Join(dir, "archive", "audit-2026-12-27T01-02-03.000.log.gz")); err == nil {
		t.Error("a backup with the name of an archived log file was accepted")
	}
	for _, path := range []string{filepath.Join(dir, "gateway.backup"), filepath.Join(dir, "archive", "gateway.backup"), filepath.Join(dir, "other", "audit.log.1")} {
		if err := check(path); err != nil {
			t.Errorf("a backup into %s: %v", path, err)
		}
	}
}
