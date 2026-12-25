// How a checked path is opened for reading on Unix: without a wait for a writer,
// so a FIFO swapped in after the check fails the descriptor check instead of
// blocking.

//go:build unix

package filecheck

import (
	"os"
	"syscall"
)

const readFlags = os.O_RDONLY | syscall.O_NONBLOCK
