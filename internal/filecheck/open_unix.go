// Opening a checked path for reading on Unix: without a wait for a writer,
// so a FIFO swapped in after the check fails the descriptor check instead of
// blocking.

//go:build unix

package filecheck

import (
	"os"
	"syscall"
)

func openRead(path string) (*os.File, error) {
	// #nosec G304 -- callers pass operator-configured paths
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
