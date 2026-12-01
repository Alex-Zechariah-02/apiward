// Files of the policy subcommands: bounded reads, and two outputs written
// in a fixed order, both or neither, never over an existing file.

package openapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

// write encodes the output and the report as 2-space JSON and writes both
// new files, or neither. Raw output is written as given.
func write(outPath string, output any, reportPath string, report any) error {
	if outPath == reportPath {
		return errors.New("the output and the report must be different files")
	}
	var files []newFile
	for _, f := range []struct {
		path  string
		value any
	}{{outPath, output}, {reportPath, report}} {
		if raw, ok := f.value.(json.RawMessage); ok {
			files = append(files, newFile{f.path, raw})
			continue
		}
		data, err := indent(f.value)
		if err != nil {
			return err
		}
		files = append(files, newFile{f.path, data})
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

// newFile is one output: its path and its whole content.
type newFile struct {
	path string
	data []byte
}

// writeNew writes each file whole to a temporary in its directory, synced
// and closed, then links it into place in the given order: a link never
// replaces an existing file, and a failure removes the temporaries and the
// names already linked, so no existing file is changed, a failure leaves no
// partial output and the same command fails the same way every time. A run
// killed while writing leaves at most a hidden temporary a retry ignores,
// never a final name that makes it refuse. Each file's directory is synced,
// so both names survive a power cut once the command succeeds.
func writeNew(files []newFile) error {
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
	defer func() {
		for _, temporary := range temps {
			// #nosec G104 -- a temporary left behind is hidden and a retry ignores it
			os.Remove(temporary)
		}
	}()
	linked := 0
	for i, temporary := range temps {
		if failure != nil {
			break
		}
		err := os.Link(temporary, files[i].path)
		if errors.Is(err, fs.ErrExist) {
			failure = fmt.Errorf("%s already exists; choose a new file", files[i].path)
			break
		}
		if err != nil {
			failure = err
			break
		}
		linked++
	}
	for i := range linked {
		if failure == nil {
			failure = filecheck.SyncDir(filepath.Dir(files[i].path))
		}
	}
	if failure != nil {
		for i := range linked {
			if err := os.Remove(files[i].path); err != nil {
				failure = errors.Join(failure, fmt.Errorf("%s was left behind; remove it by hand: %w", files[i].path, err))
			}
		}
	}
	return failure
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
