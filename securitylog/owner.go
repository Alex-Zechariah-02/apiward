// Exclusive local ownership of a security log file family: resolves the parent
// folder, verifies regular single-link files without symlinks or reparse points,
// holds an immediate exclusive lock on <active>.lock, and checks live-folder
// and lock-file identity before every file-family mutation.

package securitylog

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

// ErrHeld marks a security log held by another process.
var ErrHeld = errors.New("held by another process")

// ErrUnsafe marks an unsupported location, unsafe active or lock file, or
// unsupported exclusive file locking.
var ErrUnsafe = errors.New("unsafe security log location")

// Owner holds exclusive ownership of one security log family through its
// companion lock file <active>.lock.
type Owner struct {
	path     string
	dir      string
	lockPath string
	dirFile  *os.File
	dirInfo  os.FileInfo
	lockFile *os.File
	lockInfo os.FileInfo
	mu       sync.Mutex
	closed   bool
}

// Own resolves links in the parent folder of active, checks the active file
// and lock file, and takes an exclusive lock on <active>.lock. The error wraps
// ErrHeld when another process holds the lock, and ErrUnsafe when the location,
// either file or locking is not supported. Any other error (such as a missing
// parent folder, permission failure or storage error) may succeed on retry.
func Own(active string) (*Owner, error) {
	if active == "" {
		return nil, fmt.Errorf("security log path is empty: %w", ErrUnsafe)
	}
	abs, err := filepath.Abs(active)
	if err != nil {
		return nil, err
	}
	base := filepath.Base(abs)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return nil, fmt.Errorf("security log %s has no file name: %w", active, ErrUnsafe)
	}
	resolvedDir, err := filecheck.ResolveDir(filepath.Dir(abs))
	if err != nil {
		if filecheck.UnsafeDir(err) {
			return nil, fmt.Errorf("security log %s: %w: %w", active, ErrUnsafe, err)
		}
		return nil, err
	}
	dirFile, dirInfo, unsafe, err := filecheck.PinDir(resolvedDir)
	if err != nil {
		if unsafe {
			return nil, fmt.Errorf("security log %s: %w: %w", active, ErrUnsafe, err)
		}
		return nil, err
	}
	cleanupDir := func() error {
		if dirFile != nil {
			return dirFile.Close()
		}
		return nil
	}

	resolved, unsafe, err := filecheck.CanonicalPath(resolvedDir, base)
	if err != nil {
		if unsafe {
			return nil, errors.Join(fmt.Errorf("security log %s: %w: %w", filepath.Join(resolvedDir, base), ErrUnsafe, err), cleanupDir())
		}
		return nil, errors.Join(err, cleanupDir())
	}
	lockPath := resolved + ".lock"

	// Pre-check lock path before opening so a symlink, junction, FIFO, directory
	// or multi-link file is refused before OpenLockFile touches it.
	existed, unsafe, err := filecheck.SinglePath(lockPath)
	if err != nil {
		if unsafe {
			return nil, errors.Join(fmt.Errorf("security log %s: %w: %w", resolved, ErrUnsafe, err), cleanupDir())
		}
		return nil, errors.Join(err, cleanupDir())
	}

	lockFile, unsafe, err := filecheck.OpenLock(lockPath)
	if err != nil {
		if unsafe {
			return nil, errors.Join(fmt.Errorf("security log %s: %w: %w", resolved, ErrUnsafe, err), cleanupDir())
		}
		return nil, errors.Join(err, cleanupDir())
	}
	closeAll := func(cause error) (*Owner, error) {
		return nil, errors.Join(cause, lockFile.Close(), cleanupDir())
	}

	lockInfo, unsafe, err := filecheck.SingleFile(lockFile)
	if err != nil {
		if unsafe {
			return closeAll(fmt.Errorf("security log %s: %w: %w", resolved, ErrUnsafe, err))
		}
		return closeAll(err)
	}
	if err := checkLock(resolved, lockPath, lockInfo); err != nil {
		return closeAll(err)
	}

	if err := filecheck.Lock(lockFile); err != nil {
		switch {
		case filecheck.LockHeld(err):
			return closeAll(fmt.Errorf("security log %s is %w", resolved, ErrHeld))
		case filecheck.LockUnsupported(err):
			return closeAll(fmt.Errorf("security log %s: %w: exclusive file lock unsupported: %w", resolved, ErrUnsafe, err))
		default:
			return closeAll(err)
		}
	}

	// Re-verify lock file identity and link count after taking the lock.
	if _, unsafe, err := filecheck.SingleFile(lockFile); err != nil {
		if unsafe {
			return closeAll(fmt.Errorf("security log %s: %w: %w", resolved, ErrUnsafe, err))
		}
		return closeAll(err)
	}
	if err := checkLock(resolved, lockPath, lockInfo); err != nil {
		return closeAll(err)
	}
	if runtime.GOOS != "windows" {
		if err := lockFile.Chmod(0o600); err != nil {
			return closeAll(err)
		}
	}
	if !existed {
		if err := filecheck.SyncDir(resolvedDir); err != nil {
			return closeAll(err)
		}
	}

	// Verify the active file (if present) is a regular single-link file before returning.
	if _, unsafe, err := filecheck.SinglePath(resolved); err != nil {
		if unsafe {
			return closeAll(fmt.Errorf("security log %s: %w: %w", resolved, ErrUnsafe, err))
		}
		return closeAll(err)
	}

	return &Owner{
		path:     resolved,
		dir:      resolvedDir,
		lockPath: lockPath,
		dirFile:  dirFile,
		dirInfo:  dirInfo,
		lockFile: lockFile,
		lockInfo: lockInfo,
	}, nil
}

// Path returns the active file's path with links in its parent folder resolved.
func (o *Owner) Path() string { return o.path }

// Accept verifies that the opened active file is a regular file with one link
// and matches the file at Path while ownership still holds.
func (o *Owner) Accept(file *os.File) error {
	if file == nil {
		return fmt.Errorf("security log %s: %w: nil file", o.path, ErrUnsafe)
	}
	if err := o.Check(); err != nil {
		return err
	}
	opened, unsafe, err := filecheck.SingleFile(file)
	if err != nil {
		if unsafe {
			return fmt.Errorf("security log %s: %w: %w", o.path, ErrUnsafe, err)
		}
		return err
	}
	exists, unsafe, err := filecheck.SinglePath(o.path)
	if err != nil {
		if unsafe {
			return fmt.Errorf("security log %s: %w: %w", o.path, ErrUnsafe, err)
		}
		return err
	}
	if !exists {
		return fmt.Errorf("security log %s: %w: file disappeared before open completed", o.path, ErrUnsafe)
	}
	named, err := os.Lstat(o.path)
	if err != nil {
		return err
	}
	if !os.SameFile(opened, named) {
		return fmt.Errorf("security log %s: %w: file changed before open completed", o.path, ErrUnsafe)
	}
	if canon, err := filecheck.CanonicalFile(file); err != nil {
		return err
	} else if canon != "" && !filecheck.SamePath(canon, o.path) {
		return fmt.Errorf("security log %s: %w: opened file resolves to %s", o.path, ErrUnsafe, canon)
	}
	return nil
}

// Check verifies that the live folder and lock file still match the identities
// established when ownership was acquired.
func (o *Owner) Check() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return errors.New("security log ownership has been released")
	}
	if err := filecheck.SameDir(o.dir, o.dirInfo); err != nil {
		return fmt.Errorf("security log live folder changed: %w", err)
	}
	if _, _, err := filecheck.SingleFile(o.lockFile); err != nil {
		return fmt.Errorf("security log lock file changed: %w", err)
	}
	if _, err := matchLockPath(o.lockPath, o.lockInfo); err != nil {
		return fmt.Errorf("security log lock file changed: %w", err)
	}
	return nil
}

// Close releases the exclusive lock and leaves the lock file in place.
func (o *Owner) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return nil
	}
	o.closed = true
	var errs []error
	if o.lockFile != nil {
		errs = append(errs, o.lockFile.Close())
		o.lockFile = nil
	}
	if o.dirFile != nil {
		errs = append(errs, o.dirFile.Close())
		o.dirFile = nil
	}
	return errors.Join(errs...)
}

// checkLock compares the lock file at lockPath with want. The error wraps
// ErrUnsafe only for the file's kind or identity: a disk error can pass later.
func checkLock(active, lockPath string, want os.FileInfo) error {
	unsafe, err := matchLockPath(lockPath, want)
	if unsafe {
		return fmt.Errorf("security log %s: %w: %w", active, ErrUnsafe, err)
	}
	return err
}

func matchLockPath(lockPath string, want os.FileInfo) (unsafe bool, err error) {
	exists, unsafe, err := filecheck.SinglePath(lockPath)
	if err != nil {
		return unsafe, err
	}
	if !exists {
		return true, fmt.Errorf("%s: %w", lockPath, fs.ErrNotExist)
	}
	named, err := os.Lstat(lockPath)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist), err
	}
	if !os.SameFile(want, named) {
		return true, fmt.Errorf("%s changed", lockPath)
	}
	return false, nil
}
