// Linux: the data sync is fdatasync(2), and a full disk or quota is ENOSPC
// or EDQUOT.

package securitylog

import (
	"errors"
	"os"
	"syscall"
)

// SyncData flushes the file's data and only the metadata needed to read it
// back (fdatasync(2)); a write into blocks already written and synced
// changes neither size nor allocation, so no journal commit is needed.
func SyncData(file *os.File) error {
	conn, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var syncErr error
	err = conn.Control(func(fd uintptr) {
		for {
			syncErr = syscall.Fdatasync(int(fd))
			if syncErr != syscall.EINTR {
				return
			}
		}
	})
	if err != nil {
		return err
	}
	if syncErr != nil {
		return &os.PathError{Op: "fdatasync", Path: file.Name(), Err: syncErr}
	}
	return nil
}

// NoSpace reports a write refused because the file system or the user's
// quota has no space left.
func NoSpace(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}
