// A file of zero bytes that really takes its space on the disk.

package filecheck

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// fillStep bounds the zero buffer that Reserve writes from.
const fillStep = 1 << 20

// Reserve writes size zero bytes to path, synced, through the new temporary
// file path+".tmp" renamed into place. When ctx ends first it leaves neither.
// It refuses a negative size before it touches the file system.
func Reserve(ctx context.Context, path string, size int64) error {
	if size < 0 {
		return fmt.Errorf("reserve %s: negative size %d", path, size)
	}
	temporary := path + ".tmp"
	if err := os.Remove(temporary); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// #nosec G304 -- a temporary in the log's own folder
	file, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = errors.Join(fill(ctx, file, size), file.Close())
	if err == nil {
		err = Rename(temporary, path)
	}
	if err != nil {
		return errors.Join(err, os.Remove(temporary))
	}
	return SyncDir(filepath.Dir(path))
}

// fill writes size zero bytes to file and syncs them.
func fill(ctx context.Context, file *os.File, size int64) error {
	zeros := make([]byte, min(size, fillStep))
	for at := int64(0); at < size; {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := file.WriteAt(zeros[:min(int64(len(zeros)), size-at)], at)
		if err != nil {
			return err
		}
		at += int64(n)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return file.Sync()
}
