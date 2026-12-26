// Exclusive nonblocking file locks on Unix systems.

//go:build !windows

package filecheck

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func lock(file *os.File) error {
	return Lock(file)
}

// Lock takes an immediate nonblocking exclusive flock on file.
func Lock(file *os.File) error {
	return unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}

// LockHeld reports whether err means another process holds the lock.
func LockHeld(err error) bool {
	return errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN)
}

// LockUnsupported reports whether err means the file system does not support
// exclusive locks.
func LockUnsupported(err error) bool {
	return errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.ENOLCK) || errors.Is(err, unix.EINVAL)
}
