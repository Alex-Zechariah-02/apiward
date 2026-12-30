// A controller whose audit log cannot open yet: how often the start tries, and which
// refusals of the names end it.

package controller

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// The start makes one attempt. The next one is the writer's, a second later.
func TestFirstOwnRunsOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cfg := e.controllerConfig()
	folder := filepath.Join(e.dir, "logs")
	cfg.AuditLog = filepath.Join(folder, "audit.log")
	attempts := make(chan time.Time, 100)
	cfg.CheckPaths = func() error {
		attempts <- time.Now()
		return nil
	}
	c := e.own(cfg)
	if err := c.Audit().OpenErr(); !errors.Is(err, fs.ErrNotExist) || !c.Audit().Failed() {
		t.Fatalf("the log without its folder: %v, failed %t", err, c.Audit().Failed())
	}
	first, second := <-attempts, <-attempts
	if pause := second.Sub(first); pause < time.Second {
		t.Errorf("the second attempt came %v after the first, want a second or more", pause)
	}
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	wantFailed(t, c, false)
}

// A name that the check refuses ends the start before the log's lock is made. An error
// of the disk does not.
func TestRefusedNameEndsTheOpen(t *testing.T) {
	t.Parallel()
	refusal := errors.New("test: two settings name one file")
	for name, test := range map[string]struct {
		check error
		want  error
	}{
		"refused name": {refusal, securitylog.ErrUnsafe},
		"disk error":   {&fs.PathError{Op: "lstat", Path: "audit.log", Err: fs.ErrPermission}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			cfg := e.controllerConfig()
			cfg.CheckPaths = func() error { return test.check }
			c, err := Prepare(cfg, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			err = c.Open()
			if !errors.Is(err, test.want) {
				t.Errorf("Open = %v, want %v", err, test.want)
			}
			if _, made := os.Lstat(cfg.AuditLog + ".lock"); !errors.Is(made, fs.ErrNotExist) {
				t.Errorf("the lock file of the log: %v, want none", made)
			}
			if err == nil {
				if stopped := c.Stop(); !errors.Is(stopped, audit.ErrIncomplete) {
					t.Errorf("the stop without an open log = %v, want audit.ErrIncomplete", stopped)
				}
			}
			lock, err := store.LockDeployment(cfg.Database)
			if err != nil {
				t.Fatalf("the deployment stayed locked: %v", err)
			}
			if err := lock.Close(); err != nil {
				t.Error(err)
			}
		})
	}
}
