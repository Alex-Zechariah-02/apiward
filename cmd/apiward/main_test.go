// Routing of the command line: migrate subcommands reach the migration tool, "migrate --config" the store upgrade.

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func stderrOf(t *testing.T, args ...string) (int, string) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	t.Cleanup(func() {
		os.Stderr = saved
		writer.Close()
		reader.Close()
	})
	var output bytes.Buffer
	copied := make(chan error, 1)
	go func() {
		_, err := io.Copy(&output, reader)
		copied <- err
	}()
	os.Stderr = writer
	code := run(args)
	os.Stderr = saved
	writer.Close()
	if err := <-copied; err != nil {
		t.Fatal(err)
	}
	return code, output.String()
}

func TestRouting(t *testing.T) {
	// Serial: replaces os.Stderr of the process.
	missing := filepath.Join(t.TempDir(), "missing.json")
	cases := []struct {
		args          []string
		want, notWant string
	}{
		{[]string{"migrate", "--config", missing}, "missing.json", "is required"},
		{[]string{"policy", "export-openapi"}, "--policy is required\nusage: apiward policy export-openapi", ""},
		{[]string{"policy", "validate", "--policy", writeInvalid(t, `"schema_version"`, `"unused": 1, "schema_version"`)}, "policy refused: UNKNOWN_FIELD", "is valid"},
		{[]string{"policy", "validate", "--policy", writeInvalid(t, `"shop.list"`, `"unknown"`)}, "policy refused: INVALID_VALUE", "is valid"},
	}
	for _, c := range cases {
		code, stderr := stderrOf(t, c.args...)
		if code != 1 || !strings.Contains(stderr, c.want) || c.notWant != "" && strings.Contains(stderr, c.notWant) {
			t.Errorf("%v: exit %d, stderr %q", c.args, code, stderr)
		}
	}
	valid := filepath.Join("..", "..", "internal", "openapi", "testdata", "policy-shop.json")
	if code, stderr := stderrOf(t, "policy", "validate", "--policy", valid); code != 0 || !strings.Contains(stderr, "the policy is valid") {
		t.Errorf("valid policy: exit %d, stderr %q", code, stderr)
	}
}

// writeInvalid writes a policy the gateway refuses: a valid one with old replaced.
func writeInvalid(t *testing.T, old, replacement string) string {
	t.Helper()
	source, err := os.ReadFile(filepath.Join("..", "..", "internal", "openapi", "testdata", "policy-shop.json"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "invalid.json")
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(string(source), old, replacement)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
