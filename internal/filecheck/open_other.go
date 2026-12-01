// Opening a checked path for reading where no FIFO can be swapped in.

//go:build !unix

package filecheck

import "os"

func openRead(path string) (*os.File, error) {
	// #nosec G304 -- callers pass operator-configured paths
	return os.Open(path)
}
