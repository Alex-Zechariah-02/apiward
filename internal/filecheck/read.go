// Reading a checked, bounded regular file. The path is checked before it is
// opened, since opening a pipe or device can block, and again once open, so
// a file swapped in between is refused.

package filecheck

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
)

// ErrTooLarge refuses a file over Read's limit.
var ErrTooLarge = errors.New("the file is larger")

// ErrNotRegular refuses a directory, pipe, device or socket where a regular
// file must be.
var ErrNotRegular = errors.New("the path must name a regular file")

// Regular returns the information of the file at path, refusing anything
// but a regular file (a directory, pipe, device or socket) without opening
// it.
func Regular(path string) (os.FileInfo, error) {
	return regular(os.Stat(path))
}

func regular(info os.FileInfo, err error) (os.FileInfo, error) {
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	return info, nil
}

// OpenRegular opens the regular file at path after verifying it is regular
// before opening and that the opened descriptor still refers to the same file.
func OpenRegular(path string) (*os.File, os.FileInfo, error) {
	named, err := Regular(path)
	if err != nil {
		return nil, nil, err
	}
	// #nosec G304 -- callers pass operator-configured paths
	file, err := os.OpenFile(path, readFlags, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, nil, errors.Join(err, file.Close())
	}
	if !os.SameFile(named, info) {
		return nil, nil, errors.Join(errors.New("the file was replaced while it was opened"), file.Close())
	}
	return file, info, nil
}

// OpenIn opens the regular file name in root. It checks the open file alone, which
// saves an open on Windows: readFlags never wait for a pipe's writer.
func OpenIn(root *os.Root, name string) (*os.File, os.FileInfo, error) {
	file, err := root.OpenFile(name, readFlags, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := regular(file.Stat())
	if err != nil {
		return nil, nil, errors.Join(err, file.Close())
	}
	return file, info, nil
}

// Read reads the regular file at path, refusing one larger than limit bytes
// unread, after check, when given, accepted the opened file's information.
func Read(path string, limit int64, check func(os.FileInfo) error) ([]byte, error) {
	file, info, err := OpenRegular(path)
	if err != nil {
		return nil, err
	}
	return readOpened(file, info, limit, check)
}

// ReadIn is Read without a check, for the file name in root.
func ReadIn(root *os.Root, name string, limit int64) ([]byte, error) {
	file, info, err := OpenIn(root, name)
	if err != nil {
		return nil, err
	}
	return readOpened(file, info, limit, nil)
}

// readOpened is Read for the open file with info, which it closes.
func readOpened(file *os.File, info os.FileInfo, limit int64, check func(os.FileInfo) error) (data []byte, err error) {
	defer func() {
		err = errors.Join(err, file.Close())
	}()
	// The bounded read below reads one byte past limit.
	if limit < 0 || limit == math.MaxInt64 {
		return nil, fmt.Errorf("read limit %d is outside 0 to %d", limit, int64(math.MaxInt64-1))
	}
	if check != nil {
		if err := check(info); err != nil {
			return nil, err
		}
	}
	// Refused before any read; the bounded read still stops a file that grows.
	if info.Size() > limit {
		return nil, fmt.Errorf("%w than %d bytes", ErrTooLarge, limit)
	}
	data, err = io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w than %d bytes", ErrTooLarge, limit)
	}
	return data, nil
}
