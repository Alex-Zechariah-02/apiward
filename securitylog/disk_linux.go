// Linux: a disk's free space as an unprivileged user sees it (statfs
// f_bavail, so ext4's root reserve does not count) and its device number,
// which tells whether two folders share a disk.

package securitylog

import (
	"math"
	"math/bits"
	"os"
	"strconv"
	"syscall"
)

// DiskOf reports the free and total bytes of dir's file system and its identity,
// both read from one open descriptor, so a folder swapped between the two
// reads cannot pair one disk's space with another's identity.
func DiskOf(dir string) (Space, error) {
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return Space{}, &os.PathError{Op: "open", Path: dir, Err: err}
	}
	defer syscall.Close(fd)
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(fd, &fs); err != nil {
		return Space{}, &os.PathError{Op: "statfs", Path: dir, Err: err}
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return Space{}, &os.PathError{Op: "stat", Path: dir, Err: err}
	}
	return spaceOf(&fs, st.Dev), nil
}

// spaceOf is the Space of a statfs reading of the device dev: unknown (-1)
// for a block size the kernel never reports.
func spaceOf(fs *syscall.Statfs_t, dev uint64) Space {
	id := strconv.FormatUint(dev, 10)
	if fs.Bsize <= 0 {
		return Space{Free: -1, Total: -1, ID: id}
	}
	return Space{Free: mulBytes(fs.Bavail, fs.Bsize), Total: mulBytes(fs.Blocks, fs.Bsize), ID: id}
}

// mulBytes multiplies a block count by a block size without overflowing int64.
func mulBytes(blocks uint64, bsize int64) int64 {
	if bsize <= 0 {
		return 0
	}
	hi, lo := bits.Mul64(blocks, uint64(bsize))
	if hi != 0 {
		return math.MaxInt64
	}
	return bytesOf(lo)
}
