// Reserve tests check the refill interleaving, missing files and active-path collisions.

package audit

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestReserveStaysReleasedWhileWriterCanRetry(t *testing.T) {
	t.Parallel()
	for _, evict := range []bool{false, true} {
		name := "general"
		if evict {
			name = "eviction"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			log := reserveLog(t, "audit.log")
			path, release := log.reservePath, log.releaseReserve
			if evict {
				path, release = log.evictReservePath, log.releaseEvictReserve
			}
			log.archive.keepReserve()
			if _, err := os.Stat(path); err != nil {
				t.Fatal(err)
			}
			if !release() {
				t.Fatal("release did not remove the reserve")
			}
			log.archive.keepReserve()
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("reserve was present before the writer could retry: stat error %v", err)
			}
		})
	}
}

// The keeper never sees a released reserve gone before its pause has begun.
func TestReleaseNeverLooksDue(t *testing.T) {
	t.Parallel()
	log := reserveLog(t, "audit.log")
	for round := range 50 {
		// The archiver starts each round without a release.
		log.archive.released.Store(nil)
		if err := securitylog.MakeReserve(t.Context(), log.reservePath, 4096); err != nil {
			t.Fatal(err)
		}
		gone := make(chan bool, 1)
		go func() {
			for {
				held, due := refillDue(log.reservePath, &log.archive.released, time.Hour)
				if !held {
					gone <- due
					return
				}
			}
		}()
		if !log.releaseReserve() {
			t.Fatalf("round %d: the reserve was not released", round)
		}
		if <-gone {
			t.Fatalf("round %d: the released reserve looked due before its pause", round)
		}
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

func reserveLog(t *testing.T, name string) *AuditLog {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	log := &AuditLog{path: path, reservePath: reserveName(path), evictReservePath: evictReserveName(path)}
	log.archive = newArchiver(log, Storage{Archive: filepath.Join(dir, "archive"), Reserve: 8 << 10})
	t.Cleanup(log.archive.cancel)
	return log
}
