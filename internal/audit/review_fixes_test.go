// Ownership ends only after the last worker, no log takes a name that another log
// derives, a replaced active file stays, and failures during a deletion share it.

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestLateDrainReleasesLogLock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	archive := filepath.Join(dir, "archive")
	a := OpenAudit(path, Settings{
		MaxBytes: 64 << 10,
		MaxFiles: 8,
		WhenFull: FullEvict,
		Storage:  Storage{Archive: archive},
	})
	if err := a.OpenErr(); err != nil {
		t.Fatal(err)
	}
	// Block the archiver inside release/remove by holding a.removal while it
	// archives a rotated file, then time out Close before unlocking removal.
	rot := securitylog.RotatedName(path, time.Now().UTC().Add(-time.Minute))
	if err := os.WriteFile(rot, []byte("{\"schema\":9,\"event_id\":\"r-1\",\"time\":\"2026-12-27T00:00:00Z\",\"seq\":1,\"kind\":\"request.admitted\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.removal.Lock()
	a.archive.signal()
	// Wait until the archiver has written its audit.archived receipt and is blocked on a.removal.
	waitUntil(t, 5*time.Second, "archiver receipt written", func() bool {
		data, err := os.ReadFile(path)
		return err == nil && strings.Contains(string(data), KindArchived)
	})

	shortCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	err := a.Close(shortCtx)
	cancel()
	if err == nil {
		a.removal.Unlock()
		t.Fatal("Close succeeded while archiver was blocked on removal lock")
	}

	// While the archiver is still blocked, ownership must remain held.
	if o, ownErr := securitylog.Own(path); !errors.Is(ownErr, securitylog.ErrHeld) {
		if o != nil {
			_ = o.Close()
		}
		a.removal.Unlock()
		t.Fatalf("competing Own while blocked = %v, want ErrHeld", ownErr)
	}

	// Unblock the archiver: production late release must free the lock automatically.
	a.removal.Unlock()
	select {
	case <-a.drain.ended:
	case <-time.After(5 * time.Second):
		t.Fatal("late drain did not release log ownership after archiver finished")
	}
	owner, ownErr := securitylog.Own(path)
	if ownErr != nil {
		t.Fatalf("Own after late drain finished = %v, want nil", ownErr)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	runtime.KeepAlive(a)
}

func TestGeneratedRotationAndEvictNamesRejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	times := []time.Time{
		time.Date(2026, 12, 27, 1, 2, 3, 0, time.UTC),
		time.Date(2026, 12, 27, 1, 2, 3, 1_000_000, time.UTC),
		time.Date(2026, 12, 27, 1, 2, 3, 99_000_000, time.UTC),
		time.Date(2026, 12, 27, 1, 2, 3, 123_000_000, time.UTC),
	}
	for _, base := range []string{"audit", "audit.log", ".audit", ".audit.log"} {
		active := filepath.Join(dir, base)
		for _, at := range times {
			rot := securitylog.RotatedName(active, at)
			if err := CheckName(rot); err == nil {
				t.Errorf("CheckName(%q) = nil, want rejection (generated from %q)", filepath.Base(rot), base)
			}
		}
	}
	for _, bad := range []string{"audit.evict", "AUDIT.EVICT"} {
		if runtime.GOOS != "windows" && bad == "AUDIT.EVICT" {
			continue
		}
		if err := CheckName(filepath.Join(dir, bad)); err == nil {
			t.Errorf("CheckName(%q) = nil, want rejection (overlaps eviction reserve)", bad)
		}
	}
}

func TestRecoveryPreservesSubstitutedActive(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		fresh bool
	}{
		{name: "fresh empty active", fresh: true},
		{name: "nonempty active", fresh: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, "audit.log")
			a := OpenAudit(path, Settings{MaxBytes: 64 << 10, MaxFiles: 4, WhenFull: FullRefuse, Append: true})
			if err := a.OpenErr(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := a.Close(context.Background()); err != nil {
					t.Errorf("Close: %v", err)
				}
			})
			if !tc.fresh {
				if err := a.Commit(context.Background(), Event{Kind: RequestAdmitted, RequestID: "seed"}); err != nil {
					t.Fatal(err)
				}
			}
			// Stop the writer loop? Instead close handle and replace active file on disk,
			// preserving folder and lock, then invoke setAside under turn lock.
			a.turn.Lock()
			if a.file != nil {
				if err := a.file.Close(); err != nil {
					a.turn.Unlock()
					t.Fatal(err)
				}
				a.file = nil
			}
			moved := filepath.Join(dir, "moved-original.log")
			if err := os.Rename(path, moved); err != nil {
				a.turn.Unlock()
				t.Fatal(err)
			}
			const foreign = "foreign-content-must-stay\n"
			if err := os.WriteFile(path, []byte(foreign), 0o600); err != nil {
				a.turn.Unlock()
				t.Fatal(err)
			}
			err := a.setAside()
			a.turn.Unlock()
			if err == nil {
				t.Fatal("setAside succeeded on substituted active file, want error")
			}
			got, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatalf("substituted active file disappeared: %v", readErr)
			}
			if string(got) != foreign {
				t.Fatalf("substituted active file content = %q, want %q", string(got), foreign)
			}
			// Restore original file and reopen so Close finishes cleanly.
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(moved, path); err != nil {
				t.Fatal(err)
			}
			if err := a.reopen(); err != nil {
				t.Fatalf("reopen after restoring original: %v", err)
			}
		})
	}
}

func TestSpaceFailureDuringDeletionSharesOneEviction(t *testing.T) {
	t.Parallel()
	// The bubble's clock stands still while the test works, so the log does not recover meanwhile.
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.log")
		a := OpenAudit(path, Settings{MaxBytes: 64 << 10, MaxFiles: 8, WhenFull: FullEvict, Append: true})
		if err := a.OpenErr(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			a.moveHealth(healthNoSpace, healthWriting)
			if err := a.Close(context.Background()); err != nil {
				t.Errorf("Close: %v", err)
			}
		})
		now := time.Now().UTC()
		f1 := securitylog.RotatedName(path, now.Add(-2*time.Minute))
		f2 := securitylog.RotatedName(path, now.Add(-time.Minute))
		line := []byte("{\"schema\":9,\"event_id\":\"e-1\",\"time\":\"2026-12-27T00:00:00Z\",\"seq\":1,\"kind\":\"request.admitted\"}\n")
		if err := os.WriteFile(f1, line, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f2, line, 0o600); err != nil {
			t.Fatal(err)
		}
		r := newArchiver(a, Storage{Archive: filepath.Join(dir, "archive")})
		t.Cleanup(r.cancel)

		a.markSpace()
		a.spaceFails.Store(1)

		files, err := securitylog.Scan(dir, path)
		if err != nil {
			t.Fatal(err)
		}
		if len(files) != 2 {
			t.Fatalf("files = %d, want 2", len(files))
		}
		picked := securitylog.Eviction{File: files[0], Reason: evictPressure, Seen: 1}

		// Hold removal lock so evict pauses after receipt but before deletion completes.
		a.removal.Lock()
		done := make(chan error, 1)
		go func() { done <- r.evict(picked) }()
		// Wait until the eviction receipt is written to the active log before injecting failure 2.
		// A timer would never fire beside a goroutine that waits for the removal lock.
		written := func() bool {
			data, err := os.ReadFile(path)
			return err == nil && strings.Contains(string(data), KindEvicted)
		}
		for !written() {
			runtime.Gosched()
		}
		// Inject a second space failure while deletion is still in progress.
		a.spaceFails.Add(1)
		a.removal.Unlock()

		if err := <-done; err != nil {
			t.Fatalf("evict: %v", err)
		}
		// Because failure 2 arrived before deletion finished, it must share this eviction.
		choice := r.underPressure(files[1:], r.spaceSeen)
		if choice != (securitylog.Choice{}) {
			t.Fatalf("underPressure after in-flight failure picked %+v, want none", choice)
		}
		// A new failure after deletion finished must pick the next file.
		a.spaceFails.Add(1)
		choice = r.underPressure(files[1:], r.spaceSeen)
		if choice == (securitylog.Choice{}) {
			t.Fatal("underPressure after post-deletion failure picked nothing, want next file")
		}
	})
}

func waitUntil(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	for !ok() {
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}
