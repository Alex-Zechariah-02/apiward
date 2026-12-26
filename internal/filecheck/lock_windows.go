// Exclusive nonblocking file locks on Windows.

package filecheck

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// lockOffset, the high half of an offset, is past every content: a locked
// range refuses other readers.
const lockOffset = 1 << 30

func lock(file *os.File) error {
	return windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{OffsetHigh: lockOffset})
}

// Lock takes an immediate exclusive LockFileEx on the first byte of file.
func Lock(file *os.File) error {
	return windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
}

// LockHeld reports whether err means another process holds the lock.
func LockHeld(err error) bool {
	return errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}

// LockUnsupported reports whether err means the file system does not support
// exclusive locks.
func LockUnsupported(err error) bool {
	return errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION) || errors.Is(err, windows.ERROR_CALL_NOT_IMPLEMENTED)
}
