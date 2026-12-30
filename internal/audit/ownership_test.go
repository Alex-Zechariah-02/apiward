// Ownership tests for the security log family: exclusive owner, resolved parent
// aliases, hard links, lock-file aliases, reserved names and live-folder swap.

package audit

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestOwnerParentAliasContends(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	aim(t, alias, real)

	first := OpenAudit(filepath.Join(alias, "audit.log"), Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true})
	t.Cleanup(func() { _ = first.Close(context.Background()) })
	if err := first.OpenErr(); err != nil {
		t.Fatalf("first open through parent alias failed: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := first.Path(), filepath.Join(resolved, "audit.log"); got != want {
		t.Fatalf("resolved path = %q, want %q", got, want)
	}

	second := OpenAudit(filepath.Join(real, "audit.log"), Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true})
	t.Cleanup(func() { _ = second.Close(context.Background()) })
	if err := second.OpenErr(); !errors.Is(err, securitylog.ErrHeld) {
		t.Fatalf("second open on resolved parent = %v, want ErrHeld", err)
	}
}

func TestOwnerRefusesActiveHardLink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	extra := filepath.Join(dir, "extra.log")
	want := []byte("{\"kind\":\"request.admitted\"}\n")
	if err := os.WriteFile(active, want, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(active, extra); err != nil {
		t.Fatal(err)
	}
	a := OpenAudit(active, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true})
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	if err := a.OpenErr(); !errors.Is(err, securitylog.ErrUnsafe) {
		t.Fatalf("open on hard-linked active = %v, want ErrUnsafe", err)
	}
	got, err := os.ReadFile(extra)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("hard-linked active file changed to %q", got)
	}
}

func TestOwnerRefusesLockHardLink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	lock := active + ".lock"
	extra := filepath.Join(dir, "lock-alias")
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(lock, extra); err != nil {
		t.Fatal(err)
	}
	a := OpenAudit(active, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true})
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	if err := a.OpenErr(); !errors.Is(err, securitylog.ErrUnsafe) {
		t.Fatalf("open on hard-linked lock = %v, want ErrUnsafe", err)
	}
}

func TestOwnerRefusesLockAlias(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	lock := active + ".lock"
	if runtime.GOOS == "windows" {
		target := filepath.Join(dir, "target-dir")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		aim(t, lock, target)
	} else {
		target := filepath.Join(dir, "target")
		if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, lock); err != nil {
			t.Fatal(err)
		}
	}
	a := OpenAudit(active, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true})
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	if err := a.OpenErr(); !errors.Is(err, securitylog.ErrUnsafe) {
		t.Fatalf("open on symlink or junction lock = %v, want ErrUnsafe", err)
	}
}

func TestCheckNameRefusesReservedAndRotationNames(t *testing.T) {
	t.Parallel()
	bad := []string{
		"audit.log.lock",
		"audit.log.archive",
		"audit.log.tmp",
		"audit.log.reserve",
		"audit.log.evict.reserve",
		"audit.log.evicted",
		"audit.log.gz",
		".apiward-archive",
		".fetch-archive",
		"audit-2026-12-27T01-02-03.456.log",
		"audit.log.1",
		"audit.log.25",
	}
	if runtime.GOOS == "windows" {
		bad = append(bad, "x.lock.", "x.reserve ", "audit.log.1.", "AUDIT.LOG.LOCK", "AUDIT.LOG.TMP", ".APIWARD-ARCHIVE", "AUDIT-2026-12-27T01-02-03.456.LOG")
	}
	for _, name := range bad {
		if err := CheckName(filepath.Join("dir", name)); err == nil {
			t.Errorf("CheckName(%q) = nil, want error", name)
		}
	}
	companions := Companions(filepath.Join("dir", "audit.log"))
	hasLock := false
	for _, p := range companions {
		if filepath.Base(p) == "audit.log.lock" {
			hasLock = true
		}
	}
	if !hasLock {
		t.Errorf("Companions omits audit.log.lock: %v", companions)
	}
}

func TestOwnerDetectsParentSwapBeforeRotation(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Windows refuses renaming a directory that holds an open file handle")
	}
	base := t.TempDir()
	live := filepath.Join(base, "live")
	moved := filepath.Join(base, "moved")
	if err := os.Mkdir(live, 0o700); err != nil {
		t.Fatal(err)
	}
	active := filepath.Join(live, "audit.log")
	a := OpenAudit(active, Settings{MaxBytes: 1200, MaxFiles: 8, Append: true})
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	if err := a.OpenErr(); err != nil {
		t.Fatal(err)
	}
	if err := a.Commit(t.Context(), Event{Kind: RequestAdmitted, RequestID: "first", Path: "/a"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(live, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(live, 0o700); err != nil {
		t.Fatal(err)
	}
	// Trigger a rotation: the writer must fail the ownership check and write nothing into the replacement live folder.
	big := Event{Kind: RequestAdmitted, RequestID: "second", Path: "/" + strings.Repeat("p", 200), Subject: strings.Repeat("s", 100)}
	var failed bool
	wait, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for range 10 {
		if err := a.Commit(wait, big); err != nil {
			failed = true
			break
		}
	}
	if !failed {
		t.Fatal("commits did not fail after parent folder swap")
	}
	entries, err := os.ReadDir(live)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("writer wrote into substituted parent folder: %v", entries)
	}
	if !a.Failed() {
		t.Fatal("log stayed healthy after parent folder swap")
	}
	// Restore original folder and lock: writer recovers on retry.
	if err := os.Remove(live); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(moved, live); err != nil {
		t.Fatal(err)
	}
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	deadline := time.NewTimer(4 * time.Second)
	defer deadline.Stop()
	for a.Failed() {
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatal("log did not recover after original parent folder returned")
		}
	}
}
