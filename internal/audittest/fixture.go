// Package audittest opens the security logs that earlier versions left, for the
// tests of the packages that read them.
package audittest

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// Schema9 is the folder of the logs that a gateway of schema 9 left, seen from a
// package folder beside internal/audit. The files never change.
var Schema9 = filepath.Join("..", "audit", "testdata", "schema9")

// archivePlace stands for the archive folder's path in a fixture's file about its archive.
const archivePlace = "@ARCHIVE@"

// Open copies the Schema9 log name to a new folder without the files gone, and
// returns the path of its active file. A log with an archive has it in the
// folder "archive" beside that file.
func Open(t *testing.T, name string, gone ...string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(filepath.Join(Schema9, name))); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range gone {
		if err := root.Remove(file); err != nil {
			t.Fatal(errors.Join(err, root.Close()))
		}
	}
	path := filepath.Join(dir, "audit.log")
	const link = "audit.log.archive"
	text, err := root.ReadFile(link)
	if errors.Is(err, fs.ErrNotExist) {
		if err := root.Close(); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if err == nil {
		// 0600 as the gateway writes it.
		err = root.WriteFile(link, bytes.Replace(text, []byte(archivePlace), []byte(filepath.Join(dir, "archive")), 1), 0o600)
	}
	if err = errors.Join(err, root.Close()); err != nil {
		t.Fatal(err)
	}
	return path
}
