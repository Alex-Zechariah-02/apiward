// Files that exist only until a rename or a deletion: a copy before it gets its
// name, and the write test of an archive folder. Each gets a new name, so none
// ever opens a file that is there already, and the name's form tells what a
// crash left from the files of others.

package securitylog

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// temporarySuffix ends the name <name>.<number>.tmp of a temporary file, the
// number a uint32 in decimal without leading zeros.
const temporarySuffix = ".tmp"

// probeName is the name whose temporary files are write tests.
const probeName = ".probe"

// probeAge is the age from which a write test is one that a crash left: a
// younger one may be another process's that runs now.
const probeAge = time.Hour

// Temporary creates an empty file in root under a name that no file has, for
// the caller to fill, close and give the name name with PlaceIn. It first
// deletes the files that a crash left on the way to name or to its other form,
// packed or plain: regular files of the form <name>.<number>.tmp, and
// <name>.tmp, which earlier versions used. One process at a time may write name
// in root.
func Temporary(root *os.Root, name string) (*os.File, error) {
	plain := strings.TrimSuffix(name, PackedSuffix)
	packed := plain + PackedSuffix
	stuck, err := sweep(root, 0, func(file string) bool {
		return leftover(file, plain) || leftover(file, packed) || file == plain+temporarySuffix || file == packed+temporarySuffix
	})
	if err != nil {
		return nil, err
	}
	warnStuck(root, stuck)
	return create(root, name)
}

// Probe makes sure that root takes a synced write. Several processes may test
// one folder at once.
func Probe(root *os.Root) error {
	// A write test that cannot be deleted now is found again by the next one.
	if _, err := sweep(root, probeAge, func(file string) bool { return leftover(file, probeName) }); err != nil {
		return err
	}
	file, err := create(root, probeName)
	if err != nil {
		return err
	}
	return errors.Join(fill(file, "\n"), root.Remove(filepath.Base(file.Name())))
}

// create makes the new file <name>.<number>.tmp in root.
func create(root *os.Root, name string) (*os.File, error) {
	var random [4]byte
	rand.Read(random[:])
	number := strconv.FormatUint(uint64(binary.NativeEndian.Uint32(random[:])), 10)
	// 0600 keeps the file its owner's.
	return root.OpenFile(name+"."+number+temporarySuffix, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
}

// leftover reports whether file has the form that create gives the temporary
// files of name.
func leftover(file, name string) bool {
	number, found := strings.CutPrefix(file, name+".")
	if !found {
		return false
	}
	number, found = strings.CutSuffix(number, temporarySuffix)
	if !found {
		return false
	}
	n, err := strconv.ParseUint(number, 10, 32)
	return err == nil && strconv.FormatUint(n, 10) == number
}

// sweep deletes the regular files in root whose names own accepts and that did
// not change for age. One that cannot be deleted, such as another user's, is in
// stuck.
func sweep(root *os.Root, age time.Duration, own func(file string) bool) (stuck []string, err error) {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		file := entry.Name()
		if !entry.Type().IsRegular() || !own(file) {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if time.Since(info.ModTime()) < age {
			continue
		}
		if err := root.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			stuck = append(stuck, file)
		}
	}
	return stuck, nil
}

// warnStuck names the leftovers that sweep could not delete.
func warnStuck(root *os.Root, stuck []string) {
	if len(stuck) > 0 {
		slog.Warn("leftover files of the log cannot be deleted; delete them by hand", "folder", root.Name(), "files", stuck)
	}
}
