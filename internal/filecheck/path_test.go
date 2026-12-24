// Read-only inputs may be links to regular files; writable state may not.

package filecheck

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPathKinds(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	linked := os.Symlink(plain, link)
	for _, tc := range []struct {
		name, path        string
		readOnly, regular bool
	}{
		{"missing", filepath.Join(dir, "missing"), true, true},
		{"file", plain, true, true},
		{"directory", dir, false, false},
		{"link", link, true, false},
	} {
		if tc.name == "link" && linked != nil {
			t.Logf("this account cannot make links: %v", linked)
			continue
		}
		if err := ReadOnlyPath(tc.path); (err == nil) != tc.readOnly {
			t.Errorf("ReadOnlyPath of a %s: %v", tc.name, err)
		}
		if err := RegularPath(tc.path); (err == nil) != tc.regular {
			t.Errorf("RegularPath of a %s: %v", tc.name, err)
		}
	}
}
