// Windows: a disk's free space for the gateway's user (quotas included)
// and its volume's name, which tells whether two folders share a disk.

package securitylog

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// DiskOf reports the free and total bytes of dir's volume and its identity.
func DiskOf(dir string) (Space, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return Space{}, err
	}
	name, err := windows.UTF16PtrFromString(abs)
	if err != nil {
		return Space{}, err
	}
	var free, total, unused uint64
	if err := windows.GetDiskFreeSpaceEx(name, &free, &total, &unused); err != nil {
		return Space{}, err
	}
	id, err := volumeOf(name)
	if err != nil {
		return Space{}, err
	}
	return Space{Free: bytesOf(free), Total: bytesOf(total), ID: id}, nil
}

// volumeOf names the volume holding path: its volume GUID path, so a folder
// mounted from another volume is told apart from its drive. A network share
// has no volume GUID; its root names it.
func volumeOf(path *uint16) (string, error) {
	var root [windows.MAX_LONG_PATH]uint16
	if err := windows.GetVolumePathName(path, &root[0], windows.MAX_LONG_PATH); err != nil {
		return "", err
	}
	mount := windows.UTF16ToString(root[:])
	if strings.HasPrefix(mount, `\\`) {
		return strings.ToLower(mount), nil
	}
	var volume [windows.MAX_PATH]uint16
	if err := windows.GetVolumeNameForVolumeMountPoint(&root[0], &volume[0], windows.MAX_PATH); err != nil {
		return "", err
	}
	return strings.ToLower(windows.UTF16ToString(volume[:])), nil
}
