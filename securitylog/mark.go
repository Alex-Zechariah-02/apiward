// The ID file of an archive folder. Several processes may adopt one folder at
// once, so the first ID stays: the file is put in place whole and never replaced,
// and a damaged one is deleted under a lock first.

package securitylog

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

const (
	// markDigits is the length of an ID: 16 random bytes in hex.
	markDigits = 32
	// maxMark bounds the ID file; a longer one is damaged.
	maxMark = 128
	// temporarySuffix ends the name <mark>.<random>.tmp of an ID file that is
	// not in place yet.
	temporarySuffix = ".tmp"
)

// errDamaged marks an ID file that holds no ID.
var errDamaged = errors.New("the ID file of the archive folder is damaged")

func validMark(data []byte) bool {
	id, whole := strings.CutSuffix(string(data), "\n")
	return whole && len(id) == markDigits && strings.Trim(id, "0123456789abcdef") == ""
}

// readMark is the ID in the file mark of root.
func readMark(root *os.Root, mark string) (string, error) {
	data, err := filecheck.ReadIn(root, mark, maxMark)
	if errors.Is(err, filecheck.ErrTooLarge) || err == nil && !validMark(data) {
		return "", errDamaged
	}
	if err != nil {
		return "", err
	}
	return string(data[:markDigits]), nil
}

// identify is the ID of folder, on disk when it returns. A folder that holds
// none, or a damaged one, gets one.
func identify(folder, mark string) (id string, err error) {
	root, err := os.OpenRoot(folder)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	id, err = readMark(root, mark)
	if errors.Is(err, errDamaged) {
		if err := filecheck.Discard(folder, mark, maxMark, validMark); err != nil {
			return "", err
		}
		err = fs.ErrNotExist
	}
	if errors.Is(err, fs.ErrNotExist) {
		id, err = placeMark(root, mark)
	}
	if err != nil {
		return "", err
	}
	stuck, err := sweepMarks(root, mark)
	if err != nil {
		return "", err
	}
	if len(stuck) > 0 {
		slog.Warn("leftover files in the log archive cannot be deleted; delete them by hand", "archive", root.Name(), "files", stuck)
	}
	// Another process may have placed the ID and not synced it yet.
	return id, SyncRoot(root)
}

// placeMark puts a new ID in root and returns the ID that root then holds: the
// new one, or that of a process that placed its own first.
func placeMark(root *os.Root, mark string) (string, error) {
	var random [markDigits / 2]byte
	rand.Read(random[:])
	id := hex.EncodeToString(random[:])
	file, err := os.CreateTemp(root.Name(), mark+".*"+temporarySuffix)
	if err != nil {
		return "", err
	}
	err = fill(file, id+"\n")
	if err == nil {
		err = filecheck.Place(file.Name(), filepath.Join(root.Name(), mark))
	}
	if err != nil {
		// Whatever failed: the other process may also have swept the temporary file.
		first, failure := readMark(root, mark)
		if failure != nil {
			err = errors.Join(err, failure)
		} else {
			id, err = first, nil
		}
	}
	if left := os.Remove(file.Name()); left != nil && !errors.Is(left, fs.ErrNotExist) {
		err = errors.Join(err, left)
	}
	return id, err
}

// sweepMarks deletes the temporary files that a crash left. The folder has its
// ID, so one that a running process still writes is of no use either, and one
// that cannot be deleted, such as another user's, does not keep the log from
// its archive: its name is in stuck.
func sweepMarks(root *os.Root, mark string) (stuck []string, err error) {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, mark+".") || !strings.HasSuffix(name, temporarySuffix) {
			continue
		}
		if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			stuck = append(stuck, name)
		}
	}
	return stuck, nil
}
