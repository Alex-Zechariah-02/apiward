// Reserve tests check the refill interleaving, missing files and active-path collisions.

package audit

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

func TestReserveStaysReleasedWhileWriterCanRetry(t *testing.T) {
	// Serial: the handler runs a refill pass after removal, before release returns.
	for _, evict := range []bool{false, true} {
		name := "general"
		if evict {
			name = "eviction"
		}
		t.Run(name, func(t *testing.T) {
			log := reserveLog(t, "audit.log")
			path, release := log.reservePath, log.releaseReserve
			if evict {
				path, release = log.evictReservePath, log.releaseEvictReserve
			}
			log.archive.keepReserve()
			if _, err := os.Stat(path); err != nil {
				t.Fatal(err)
			}
			called := false
			previous := slog.Default()
			slog.SetDefault(slog.New(refillHandler{
				Handler: slog.DiscardHandler,
				refill: func(record slog.Record) {
					record.Attrs(func(attr slog.Attr) bool {
						if attr.Key == "reserve" && attr.Value.String() == path {
							called = true
							log.archive.keepReserve()
						}
						return true
					})
				},
			}))
			t.Cleanup(func() { slog.SetDefault(previous) })
			if !release() || !called {
				t.Fatal("release did not remove the reserve and reach the refill check")
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("reserve was present before the writer could retry: stat error %v", err)
			}
		})
	}
}

func TestMissingReserveCanBeMadeWithoutPause(t *testing.T) {
	t.Parallel()
	log := reserveLog(t, "audit.log")
	if log.releaseReserve() || log.releaseEvictReserve() {
		t.Fatal("a missing reserve was released")
	}
	log.archive.keepReserve()
	for _, path := range []string{log.reservePath, log.evictReservePath} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("creating %s after a failed release: %v", path, err)
		}
	}
}

func TestReleasingReservesKeepsTheActiveLogAndOtherReserve(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"audit.reserve", "audit.evict.log"} {
		t.Run(name, func(t *testing.T) {
			log := reserveLog(t, name)
			content := "active audit record\n"
			if err := os.WriteFile(log.path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			log.archive.keepReserve()
			if !log.releaseReserve() {
				t.Error("general reserve could not be released")
			}
			if _, err := os.Stat(log.evictReservePath); err != nil {
				t.Errorf("general reserve release removed the eviction reserve: %v", err)
			}
			if !log.releaseEvictReserve() {
				t.Error("eviction reserve could not be released independently")
			}
			got, err := os.ReadFile(log.path)
			if err != nil || string(got) != content {
				t.Errorf("releasing the reserves changed the active log: %q (%v)", got, err)
			}
		})
	}
}

type refillHandler struct {
	slog.Handler
	refill func(slog.Record)
}

func (h refillHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h refillHandler) Handle(ctx context.Context, record slog.Record) error {
	h.refill(record)
	return h.Handler.Handle(ctx, record)
}

func reserveLog(t *testing.T, name string) *AuditLog {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	log := &AuditLog{path: path, reservePath: reserveName(path), evictReservePath: evictReserveName(path)}
	log.archive = newArchiver(log, Settings{Storage: Storage{Archive: filepath.Join(dir, "archive"), Reserve: 8 << 10}})
	t.Cleanup(log.archive.cancel)
	return log
}
