// How a file is opened for reading on Unix: without a wait for a writer, so a
// FIFO swapped in after a check fails the descriptor check instead of blocking.

//go:build unix

package filecheck

import (
	"os"
	"syscall"
)

const readFlags = os.O_RDONLY | syscall.O_NONBLOCK

// Open opens the file at path for reading. Renaming or deleting it while it is
// open succeeds; the open handle keeps reading the same file.
func Open(path string) (*os.File, error) {
	// #nosec G304 -- callers pass operator-configured paths
	return os.OpenFile(path, readFlags, 0)
}
