// Ownership tests for securitylog.Owner: exclusive cross-process lock,
// canonical parent resolution, persistent lock file, unsafe active/lock files,
// Accept checks, Check on live-folder/lock swaps, and recoverable missing folder.

package securitylog

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

const holdEnv = "APIWARD_TEST_HOLD_OWNER"

// TestOwnerChildHelper runs inside a child process to prove real cross-process
// lock contention on both Linux and Windows.
func TestOwnerChildHelper(t *testing.T) {
	active := os.Getenv(holdEnv)
	if active == "" {
		return
	}
	owner, err := Own(active)
	if err != nil {
		if errors.Is(err, ErrHeld) {
			os.Exit(42)
		}
		t.Fatalf("unexpected child Own error: %v", err)
	}
	if err := owner.Close(); err != nil {
		t.Fatalf("child Close error: %v", err)
	}
	os.Exit(0)
}

func runChildOwn(t *testing.T, active string) (int, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestOwnerChildHelper$")
	cmd.Env = append(os.Environ(), holdEnv+"="+active)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return exitErr.ExitCode(), string(out)
	}
	t.Fatalf("running child helper: %v (%s)", err, out)
	return -1, ""
}

func linkDir(t *testing.T, link, target string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		return
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v: %s", err, out)
	}
}

func TestOwnCrossProcessAndPersistence(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")

	first, err := Own(active)
	if err != nil {
		t.Fatalf("Own(%s): %v", active, err)
	}
	lockPath := first.Path() + ".lock"
	before, err := os.Lstat(lockPath)
	if err != nil {
		t.Fatalf("lock file missing: %v", err)
	}
	if runtime.GOOS != "windows" && before.Mode().Perm() != 0o600 {
		t.Fatalf("lock mode = %o, want 0600", before.Mode().Perm())
	}

	// Real second process must see ErrHeld (exit code 42) immediately.
	if code, out := runChildOwn(t, active); code != 42 {
		t.Fatalf("child Own while held exited %d (%s), want 42 (ErrHeld)", code, out)
	}

	// Same-process contender also fails with ErrHeld.
	if second, err := Own(active); !errors.Is(err, ErrHeld) {
		if second != nil {
			_ = second.Close()
		}
		t.Fatalf("same-process Own = (%v, %v), want ErrHeld", second, err)
	}

	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Lock file stays in place with the same identity across close and reopen.
	after, err := os.Lstat(lockPath)
	if err != nil {
		t.Fatalf("lock file removed on close: %v", err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("lock file identity changed after close")
	}

	// Child process succeeds once released.
	if code, out := runChildOwn(t, active); code != 0 {
		t.Fatalf("child Own after release exited %d (%s), want 0", code, out)
	}
}

func TestOwnResolvesParentAlias(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	aliasDir := filepath.Join(base, "alias")
	linkDir(t, aliasDir, realDir)

	owner, err := Own(filepath.Join(aliasDir, "audit.log"))
	if err != nil {
		t.Fatalf("Own via alias: %v", err)
	}
	t.Cleanup(func() { _ = owner.Close() })

	resolvedReal, err := filepath.EvalSymlinks(realDir)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(resolvedReal, "audit.log"); owner.Path() != want {
		t.Fatalf("Path() = %q, want %q", owner.Path(), want)
	}
	if code, out := runChildOwn(t, filepath.Join(realDir, "audit.log")); code != 42 {
		t.Fatalf("child Own on resolved dir exited %d (%s), want 42 (ErrHeld)", code, out)
	}
}

func TestOwnRefusesUnsafeFiles(t *testing.T) {
	t.Parallel()
	t.Run("active hard link", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		active := filepath.Join(dir, "audit.log")
		if err := os.WriteFile(active, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(active, filepath.Join(dir, "extra.log")); err != nil {
			t.Fatal(err)
		}
		if owner, err := Own(active); !errors.Is(err, ErrUnsafe) {
			if owner != nil {
				_ = owner.Close()
			}
			t.Fatalf("Own on hard-linked active = %v, want ErrUnsafe", err)
		}
	})
	t.Run("lock hard link", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		active := filepath.Join(dir, "audit.log")
		if err := os.WriteFile(active+".lock", nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(active+".lock", filepath.Join(dir, "lock-extra")); err != nil {
			t.Fatal(err)
		}
		if owner, err := Own(active); !errors.Is(err, ErrUnsafe) {
			if owner != nil {
				_ = owner.Close()
			}
			t.Fatalf("Own on hard-linked lock = %v, want ErrUnsafe", err)
		}
	})
	t.Run("active directory", func(t *testing.T) {
		t.Parallel()
		active := filepath.Join(t.TempDir(), "audit.log")
		if err := os.Mkdir(active, 0o700); err != nil {
			t.Fatal(err)
		}
		if owner, err := Own(active); !errors.Is(err, ErrUnsafe) {
			if owner != nil {
				_ = owner.Close()
			}
			t.Fatalf("Own on directory active = %v, want ErrUnsafe", err)
		}
	})
	t.Run("lock directory", func(t *testing.T) {
		t.Parallel()
		active := filepath.Join(t.TempDir(), "audit.log")
		if err := os.Mkdir(active+".lock", 0o700); err != nil {
			t.Fatal(err)
		}
		if owner, err := Own(active); !errors.Is(err, ErrUnsafe) {
			if owner != nil {
				_ = owner.Close()
			}
			t.Fatalf("Own on directory lock = %v, want ErrUnsafe", err)
		}
	})
	t.Run("lock alias", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		active := filepath.Join(dir, "audit.log")
		lock := active + ".lock"
		if runtime.GOOS == "windows" {
			target := filepath.Join(dir, "dir-target")
			if err := os.Mkdir(target, 0o700); err != nil {
				t.Fatal(err)
			}
			linkDir(t, lock, target)
		} else {
			target := filepath.Join(dir, "target")
			if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, lock); err != nil {
				t.Fatal(err)
			}
		}
		if owner, err := Own(active); !errors.Is(err, ErrUnsafe) {
			if owner != nil {
				_ = owner.Close()
			}
			t.Fatalf("Own on symlink/junction lock = %v, want ErrUnsafe", err)
		}
	})
	t.Run("missing parent is recoverable", func(t *testing.T) {
		t.Parallel()
		missing := filepath.Join(t.TempDir(), "absent", "audit.log")
		owner, err := Own(missing)
		if owner != nil || !errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrUnsafe) || errors.Is(err, ErrHeld) {
			t.Fatalf("Own on missing parent = (%v, %v), want recoverable fs.ErrNotExist", owner, err)
		}
	})
}

func TestOwnerAcceptAndCheck(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	owner, err := Own(active)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })

	// Accept valid regular active file.
	f, err := os.OpenFile(owner.Path(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.Accept(f); err != nil {
		_ = f.Close()
		t.Fatalf("Accept valid active file: %v", err)
	}
	// Accept refuses a different file than Path.
	other, err := os.OpenFile(filepath.Join(dir, "other.log"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := owner.Accept(other); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("Accept mismatched file = %v, want ErrUnsafe", err)
	}
	_ = other.Close()

	// Accept refuses an active file that gained a second hard link.
	if err := os.Link(owner.Path(), filepath.Join(dir, "hardlink.log")); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := owner.Accept(f); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("Accept hard-linked active file = %v, want ErrUnsafe", err)
	}
	_ = f.Close()

	if err := owner.Check(); err != nil {
		t.Fatalf("Check on intact owner: %v", err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if err := owner.Check(); err == nil {
		t.Fatal("Check after Close = nil, want error")
	}
}
