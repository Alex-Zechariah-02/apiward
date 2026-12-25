// How a checked path is opened for reading where no FIFO can be swapped in.

//go:build !unix

package filecheck

import "os"

const readFlags = os.O_RDONLY
