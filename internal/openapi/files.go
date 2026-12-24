// Files of the policy subcommands: bounded reads, and two outputs written
// in a fixed order, both or neither; a foreign existing file is never replaced.

package openapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

// write encodes the output and the report as 2-space JSON and writes both
// new files, or neither. Raw output is written as given.
func write(outPath string, output any, reportPath string, report any) error {
	if outPath == reportPath {
		return errors.New("the output and the report must be different files")
	}
	var files [2]newFile
	for i, f := range [len(files)]struct {
		path  string
		value any
	}{{outPath, output}, {reportPath, report}} {
		if raw, ok := f.value.(json.RawMessage); ok {
			files[i] = newFile{f.path, raw}
			continue
		}
		data, err := indent(f.value)
		if err != nil {
			return err
		}
		files[i] = newFile{f.path, data}
	}
	return writeNew(files)
}

// indent is the written form of a JSON output: 2-space indent, final newline.
func indent(value any) ([]byte, error) {
	data, err := json.MarshalIndent(value, "", "  ")
	return append(data, '\n'), err
}

// readLimited reads the regular file at path, at most limit bytes, and
// refuses a longer one.
func readLimited(path string, limit int64, name string) ([]byte, error) {
	data, err := filecheck.Read(path, limit, nil)
	if errors.Is(err, filecheck.ErrTooLarge) {
		const mib = 1 << 20
		if limit%mib == 0 {
			return nil, fmt.Errorf("the %s file is larger than %d MiB", name, limit/mib)
		}
		return nil, fmt.Errorf("the %s file is larger than %d bytes", name, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("%s file: %w", name, err)
	}
	return data, nil
}

type newFile struct {
	path string
	data []byte
}

type existsError struct {
	path string
	err  error
}

func (e existsError) Error() string {
	return fmt.Sprintf("%s already exists; choose a new file", e.path)
}

func (e existsError) Unwrap() error { return e.err }

// writeNew writes each file whole to a temporary in its directory, synced
// and closed, then links it into place in the given order: a link never
// replaces an existing file, and a failure removes the temporaries and the
// names linked or adopted, so a failure leaves no partial output. When a kill
// between two links left the first name beside its temporary, a retry whose
// bytes match adopts it as its own unfinished output and writes the rest.
// Each file's directory is synced, so both names survive a power cut once
// the command succeeds.
func writeNew(files [2]newFile) error {
	var temps []string
	var failure error
	for _, f := range files {
		temporary, err := stage(f)
		if err != nil {
			failure = err
			break
		}
		temps = append(temps, temporary)
	}
	linked := 0
	adopted := ""
	for i, temporary := range temps {
		if failure != nil {
			break
		}
		err := filecheck.Link(temporary, files[i].path)
		if errors.Is(err, fs.ErrExist) {
			if i == 0 {
				orphan, ok, statErr := unfinished(files[i], files[1].path)
				if statErr != nil {
					failure = statErr
					break
				}
				if ok {
					adopted = orphan
					linked++
					continue
				}
			}
			failure = existsError{path: files[i].path, err: err}
			break
		}
		if err != nil {
			failure = err
			break
		}
		linked++
	}
	if adopted != "" {
		temps = append(temps, adopted)
	}
	for _, f := range files[:linked] {
		if failure == nil {
			failure = filecheck.SyncDir(filepath.Dir(f.path))
		}
	}
	failure = errors.Join(failure, discard(temps))
	if failure != nil {
		var outputs []string
		for _, f := range files[:linked] {
			outputs = append(outputs, f.path)
		}
		failure = errors.Join(failure, discard(outputs))
	}
	return failure
}

// discard removes each path and names every one it had to leave.
func discard(paths []string) error {
	var left error
	for _, path := range paths {
		if err := os.Remove(path); err != nil {
			left = errors.Join(left, fmt.Errorf("%s was left behind; remove it by hand: %w", path, err))
		}
	}
	return left
}

// unfinished returns the temporary whose hard link is f.path when that file
// holds exactly f's bytes and next is absent: the state a kill between two
// links leaves. Without both proofs the file is foreign and stays untouched.
func unfinished(f newFile, next string) (string, bool, error) {
	if _, err := os.Lstat(next); err == nil {
		return "", false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", false, err
	}
	orphan, ok := linkedTemporary(f)
	return orphan, ok, nil
}

// linkedTemporary returns the temporary whose hard link is f.path when that
// file holds exactly f's bytes; without that proof the file is foreign.
func linkedTemporary(f newFile) (string, bool) {
	data, err := filecheck.Read(f.path, int64(len(f.data)), nil)
	if err != nil || !bytes.Equal(data, f.data) {
		return "", false
	}
	info, err := os.Stat(f.path)
	if err != nil {
		return "", false
	}
	entries, err := os.ReadDir(filepath.Dir(f.path))
	if err != nil {
		return "", false
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, ".out-") || !strings.HasSuffix(name, ".tmp") {
			continue
		}
		candidate, err := entry.Info()
		if err == nil && os.SameFile(info, candidate) {
			return filepath.Join(filepath.Dir(f.path), name), true
		}
	}
	return "", false
}

// stage writes f's content to a temporary file in f's directory, synced and
// closed, and returns its name for writeNew to link into place or remove.
func stage(f newFile) (string, error) {
	// 0o600 keeps other local users from reading the policy or report written here.
	file, err := os.CreateTemp(filepath.Dir(f.path), ".out-*.tmp")
	if err != nil {
		return "", err
	}
	temporary := file.Name()
	if err = file.Chmod(0o600); err == nil {
		_, err = file.Write(f.data)
	}
	if err == nil {
		err = file.Sync()
	}
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", errors.Join(err, os.Remove(temporary))
	}
	return temporary, nil
}
