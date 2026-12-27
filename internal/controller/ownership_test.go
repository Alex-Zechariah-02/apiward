// Ownership tests at controller open: two separate databases sharing one
// security log refuse the second owner and leave its deployment lock free.

package controller

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestTwoDatabasesSharingOneLogRefuseSecondOpen(t *testing.T) {
	t.Parallel()
	first := newEnv(t)
	second := newEnv(t)

	cfg1 := first.controllerConfig()
	cfg2 := second.controllerConfig()
	cfg2.AuditLog = cfg1.AuditLog

	c1, err := Prepare(cfg1, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := c1.Open(); err != nil {
		t.Fatalf("first open failed: %v", err)
	}
	t.Cleanup(func() { _ = c1.Stop() })

	// Flush c1's async startup records before snapshotting the log bytes.
	if err := c1.Audit().Commit(context.Background(), audit.Event{Kind: audit.RequestAdmitted, RequestID: "seed"}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(cfg1.AuditLog)
	if err != nil {
		t.Fatal(err)
	}

	c2, err := Prepare(cfg2, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	err = c2.Open()
	if !errors.Is(err, securitylog.ErrHeld) {
		if err == nil {
			_ = c2.Stop()
		}
		t.Fatalf("second controller open sharing log = %v, want ErrHeld", err)
	}

	// Second deployment's own database lock must be released again.
	lock, lockErr := store.LockDeployment(cfg2.Database)
	if lockErr != nil {
		t.Fatalf("second deployment lock stayed held after log conflict: %v", lockErr)
	}
	_ = lock.Close()

	after, err := os.ReadFile(cfg1.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("second contender modified the shared active log")
	}
}

func TestControllerOpenLockOrderAndFailureClassification(t *testing.T) {
	t.Parallel()
	t.Run("deployment lock fails before taking log lock", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		cfg := e.controllerConfig()
		depLock, err := store.LockDeployment(cfg.Database)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = depLock.Close() })

		c, err := Prepare(cfg, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Open(); !errors.Is(err, store.ErrHeld) {
			t.Fatalf("Open with held deployment lock = %v, want store.ErrHeld", err)
		}
		// Log lock must remain untouched and acquirable.
		owner, err := securitylog.Own(cfg.AuditLog)
		if err != nil {
			t.Fatalf("log lock not free after deployment conflict: %v", err)
		}
		_ = owner.Close()
	})
	t.Run("unsafe log fails open and frees deployment lock", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		cfg := e.controllerConfig()
		if err := os.Mkdir(cfg.AuditLog, 0o700); err != nil {
			t.Fatal(err)
		}
		c, err := Prepare(cfg, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Open(); !errors.Is(err, securitylog.ErrUnsafe) {
			t.Fatalf("Open with directory at audit log = %v, want securitylog.ErrUnsafe", err)
		}
		depLock, err := store.LockDeployment(cfg.Database)
		if err != nil {
			t.Fatalf("deployment lock stayed held after unsafe log: %v", err)
		}
		_ = depLock.Close()
	})
	t.Run("held log fails before opening database", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		cfg := e.controllerConfig()
		owner, err := securitylog.Own(cfg.AuditLog)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = owner.Close() })
		// Hold SQLite's exclusive lock directly so OpenStore returns store.ErrHeld if reached before ownLog.
		db, err := store.Connect(context.Background(), cfg.Database, store.JournalWAL)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		c, err := Prepare(cfg, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Open(); !errors.Is(err, securitylog.ErrHeld) {
			t.Fatalf("Open with held log and busy db = %v, want securitylog.ErrHeld", err)
		}
	})
	t.Run("missing parent folder leaves controller open with failed audit log", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		cfg := e.controllerConfig()
		cfg.AuditLog = filepath.Join(e.dir, "missing-dir", "audit.log")
		c, err := Prepare(cfg, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Open(); err != nil {
			t.Fatalf("Open with missing log parent = %v, want nil (gateway runs unavailable)", err)
		}
		t.Cleanup(func() { _ = c.Stop() })
		if !c.Audit().Failed() {
			t.Fatal("audit log reported healthy despite missing parent folder")
		}
	})
}

// The deployment lock goes back after the log's: while a producer of the log is
// still at work, nobody else can take the deployment.
func TestReleaseAfterAuditReleasesDeploymentLock(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cfg := e.controllerConfig()
	lock, err := store.LockDeployment(cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	log := audit.OpenAudit(cfg.AuditLog, audit.Settings{MaxBytes: 64 << 10, MaxFiles: 4, WhenFull: audit.FullRefuse})
	if err := errors.Join(log.OpenErr(), registered(log)); err != nil {
		t.Fatal(errors.Join(err, lock.Close()))
	}
	released := make(chan error, 1)
	c := &Controller{logger: slog.New(slog.DiscardHandler)}
	go func() { released <- c.failOpen(t.Context(), nil, holdings{log: log, lock: lock}) }()
	for registered(log) == nil {
		log.Release() // the release has not begun yet
	}
	if other, err := store.LockDeployment(cfg.Database); !errors.Is(err, store.ErrHeld) {
		t.Errorf("deployment lock beside a producer at work = %v, want store.ErrHeld", err)
		if err == nil {
			t.Error(other.Close())
		}
	}
	log.Release()
	if err := <-released; err != nil {
		t.Fatal(err)
	}
	other, err := store.LockDeployment(cfg.Database)
	if err != nil {
		t.Fatalf("deployment lock after the release = %v, want nil", err)
	}
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
}

// registered registers a producer in log, or says that its registration is closed.
func registered(log *audit.AuditLog) error {
	if !log.Register() {
		return errors.New("the registration is closed")
	}
	return nil
}
