// The lock of Discard on Windows.

package filecheck

import (
	"os"

	"golang.org/x/sys/windows"
)

// lockOffset, the high half of an offset, is past every content: a locked
// range refuses other readers.
const lockOffset = 1 << 30

func lock(file *os.File) error {
	return windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{OffsetHigh: lockOffset})
}
