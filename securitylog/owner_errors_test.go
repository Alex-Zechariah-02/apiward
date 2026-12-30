// Which lock file errors refuse a location for good: a changed file wraps
// ErrUnsafe, an error of the disk stays plain, so a later attempt may succeed.

package securitylog

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// newLock makes a lock file and returns its path and identity.
func newLock(t *testing.T) (string, os.FileInfo) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log.lock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Windows reads the identity at the first comparison, so do it before a change.
	if !os.SameFile(info, info) {
		t.Fatal("the lock file has no identity")
	}
	return path, info
}

func TestOwnKeepsDiskErrorsPlain(t *testing.T) {
	t.Parallel()
	t.Run("folder without search permission", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("no mode bit keeps this user from the folder")
		}
		path, info := newLock(t)
		dir := filepath.Dir(path)
		if err := os.Chmod(dir, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Error(err)
			}
		})
		if err := checkLock("audit.log", path, info); !errors.Is(err, fs.ErrPermission) || errors.Is(err, ErrUnsafe) {
			t.Fatalf("checkLock = %v, want a plain permission error", err)
		}
	})
	t.Run("failed lookup", func(t *testing.T) {
		t.Parallel()
		path, info := newLock(t)
		// Every system refuses to look up a name that holds a zero byte.
		if err := checkLock("audit.log", path+"\x00", info); err == nil || errors.Is(err, ErrUnsafe) {
			t.Fatalf("checkLock = %v, want a plain error", err)
		}
	})
}

func TestOwnRefusesAChangedLock(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(path string) error{
		"swapped": func(path string) error {
			if err := os.Rename(path, path+".old"); err != nil {
				return err
			}
			return os.WriteFile(path, nil, 0o600)
		},
		"removed": os.Remove,
		"second link": func(path string) error {
			return os.Link(path, path+".link")
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path, info := newLock(t)
			if err := checkLock("audit.log", path, info); err != nil {
				t.Fatalf("checkLock on the same file = %v", err)
			}
			if err := change(path); err != nil {
				t.Fatal(err)
			}
			if err := checkLock("audit.log", path, info); !errors.Is(err, ErrUnsafe) {
				t.Fatalf("checkLock = %v, want ErrUnsafe", err)
			}
		})
	}
}
