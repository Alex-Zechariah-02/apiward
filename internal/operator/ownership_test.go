// Ownership tests for operator commands: a command beside another owner of the
// security log refuses before changing any file, including install.

package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

// A log that a later attempt could open refuses the command too, and keeps no lock.
func TestCommandRefusesAnUnopenedLog(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	// The start reads the older file for the outcome of the request, and cannot.
	admitted := fmt.Sprintf(`{"schema":8,"time":%q,"kind":"request.admitted","request_id":"open"}`+"\n", time.Now().UTC().Format(time.RFC3339Nano))
	damaged := securitylog.RotatedName(logPath, time.Now().Add(-time.Second)) + securitylog.PackedSuffix
	for name, text := range map[string]string{logPath: admitted, damaged: "not gzip", filepath.Join(dir, "gateway.json"): "{}"} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := Config{
		Database:           filepath.Join(dir, "gateway.db"),
		AuditLog:           logPath,
		AuditMaxBytes:      audit.DefaultAuditBytes,
		AuditMaxFiles:      audit.DefaultAuditFiles,
		AuditAppend:        true,
		AuditOutcomeWindow: time.Minute,
		IdentityKey:        filepath.Join(dir, "identity.pem"),
		Signer:             func() (audit.Signer, error) { return nil, nil },
	}
	code, err := Run("install", cfg, map[string]string{"config": filepath.Join(dir, "gateway.json"), "admin": "ops"})
	if code != 1 || !errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, audit.ErrIncomplete) {
		t.Errorf("install beside a damaged log = (%d, %v), want exit 1 and the cause alone", code, err)
	}
	if _, err := os.Stat(cfg.Database); !os.IsNotExist(err) {
		t.Errorf("install created a database: %v", err)
	}
	if text, err := os.ReadFile(logPath); err != nil || string(text) != admitted {
		t.Errorf("the log holds %q (%v), want it unchanged", text, err)
	}
	owner, err := securitylog.Own(logPath)
	if err != nil {
		t.Fatalf("the command kept the lock of the log: %v", err)
	}
	if err := owner.Close(); err != nil {
		t.Error(err)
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

// A run waits for a log that the disk does not give now. A command does not: it changes
// nothing without its record.
func TestPermissionErrorDoesNotRefuseARun(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	denied := filepath.Join(dir, "denied")
	if err := os.Mkdir(denied, 0o700); err != nil {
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
	met := false
	for name, folder := range map[string]string{
		"permission denied":  denied,
		"refused by Linux":   filepath.Join(dir, strings.Repeat("a", 300)),
		"refused by Windows": filepath.Join(dir, "a|b"),
	} {
		cfg := Config{Database: filepath.Join(dir, "gateway.db"), AuditLog: filepath.Join(folder, "audit.log")}
		if _, err := os.Lstat(cfg.AuditLog); err == nil || os.IsNotExist(err) {
			continue // this system gives no error of the disk here
		}
		met = true
		check := func(command string) error {
			return CheckPaths(filepath.Join(dir, "gateway.json"), cfg, command, map[string]string{"output": filepath.Join(dir, "gateway.backup")})
		}
		if err := check("run"); err != nil {
			t.Errorf("%s: a run is refused: %v", name, err)
		}
		if err := check("backup"); err == nil {
			t.Errorf("%s: a backup is accepted", name)
		}
	}
	if !met {
		t.Error("no name met an error of the disk")
	}
	wrong := filepath.Join(dir, "wrong.log")
	if err := os.Mkdir(wrong, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckPaths(filepath.Join(dir, "gateway.json"), Config{Database: filepath.Join(dir, "gateway.db"), AuditLog: wrong}, "run", nil); err == nil {
		t.Error("a folder in place of the log was accepted")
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
