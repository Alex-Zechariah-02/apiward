// Evictions and lookups while the archive folder may be away. None of its files
// is then listed, as in an empty one that the log adopted while its disk was
// disconnected, which proves nothing about older files.

package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// hidden reports whether the archive folder may hold files that the listing
// files lacks: it is a folder of its own and none of its files is listed.
// Without an archive nothing is hidden.
func (r *archiver) hidden(files []securitylog.File) bool {
	if r == nil || r.dir == "" || slices.ContainsFunc(files, func(f securitylog.File) bool { return f.Archived }) {
		return false
	}
	same, err := securitylog.SameFolder(r.dir, r.live)
	return err != nil || !same
}

// evictHidden evicts picked while older files may be hidden, so it always
// leaves a tombstone. It then removes the tombstone of the file rotated
// before picked: only picked named that file. So each run of evicted files
// keeps one tombstone however long the archive is away, and the tombstones
// added then are at most one more than the files that stay in the log folder.
func (r *archiver) evictHidden(picked securitylog.Eviction) error {
	named, err := predecessor(picked.File.Path())
	if err != nil {
		return fmt.Errorf("%w: %w", securitylog.ErrUnreadable, err)
	}
	picked.Older = true
	if err := r.evict(picked); err != nil {
		return err
	}
	if _, ok := securitylog.Parse(named, r.log.path); !ok {
		return nil
	}
	r.forget(named)
	return nil
}

// forget removes the tombstone of the rotated file name. One that stays only
// names a file that readers already know is gone, so a failure is logged and
// the eviction before it stands.
func (r *archiver) forget(name string) {
	err := os.Remove(filepath.Join(r.live, name+evictedSuffix))
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return
	}
	diagnose(slog.LevelError, "removing a security log tombstone", "name", name, "error", err)
}

// rise makes later rotated names follow those of files and the one that the active
// file names, which an archive that is away can hold: the clock can have been set
// back since the last run.
func (a *AuditLog) rise(files []securitylog.File) error {
	named, err := predecessor(a.path)
	if err != nil {
		return err
	}
	if f, ok := securitylog.Parse(named, a.path); ok {
		files = append(slices.Clone(files), f)
	}
	a.turn.Lock()
	defer a.turn.Unlock()
	for _, f := range files {
		if f.Rotated.After(a.lastName) {
			a.lastName = f.Rotated
		}
	}
	return nil
}

// predecessor is the file that the first record of the file at path names as
// rotated before it, or "".
func predecessor(path string) (name string, err error) {
	file, err := OpenRecords(path)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	line, err := bufio.NewReaderSize(file, MaxRecordBytes).ReadSlice('\n')
	if errors.Is(err, io.EOF) || errors.Is(err, bufio.ErrBufferFull) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return rotatedBefore(line), nil
}

// rotatedBefore is the file that line, the first of a file, names as the one
// before it, or "".
func rotatedBefore(line []byte) string {
	var first struct {
		Kind   string `json:"kind"`
		Reason string `json:"reason"`
		File   string `json:"file"`
	}
	if json.Unmarshal(line, &first) != nil {
		return ""
	}
	return FileBefore(first.Kind, first.Reason, first.File)
}

// FileBefore is the file that the first record of a file, of this kind, names in
// its fields reason and file as the one before it, or "". The record of a
// replacement stands in place of audit.rotated.
func FileBefore(kind, reason, name string) string {
	// Older versions could name the active file, which is not one before it.
	if kind == KindRotated || replacement(kind, reason) && activeOf([]string{name}) != "" {
		return name
	}
	return ""
}

// replacement reports a record that a file was replaced after a failure.
func replacement(kind, reason string) bool {
	return kind == KindRecovered && (reason == reasonSync || reason == reasonRotation)
}
