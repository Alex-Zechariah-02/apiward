// Ownership tests for operator commands: a command beside another owner of the
// security log refuses before changing any file, including install.

package operator

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
