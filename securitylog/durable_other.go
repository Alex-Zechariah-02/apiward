//go:build !linux

// Other systems: the data sync is File.Sync (FlushFileBuffers on Windows),
// and a full disk is ERROR_DISK_FULL or ERROR_HANDLE_DISK_FULL on Windows,
// ENOSPC elsewhere.

package securitylog

import (
	"errors"
	"os"
	"runtime"
	"syscall"
)

// SyncData flushes the file's data and metadata with File.Sync.
func SyncData(file *os.File) error { return file.Sync() }

// Windows reports a full disk as ERROR_DISK_FULL or ERROR_HANDLE_DISK_FULL.
const (
	errorDiskFull   = syscall.Errno(112)
	errorHandleFull = syscall.Errno(39)
)

// NoSpace reports a write refused because the file system has no space left.
func NoSpace(err error) bool {
	if runtime.GOOS == "windows" {
		return errors.Is(err, errorDiskFull) || errors.Is(err, errorHandleFull)
	}
	return errors.Is(err, syscall.ENOSPC)
}
