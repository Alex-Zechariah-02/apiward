// The settings file is read only as a regular file, directly or through a
// link (a container's mounted configuration).

package gateway

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

func TestSettingsFileRead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	valid := string(configDocument(t, dir, nil))
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readNativeConfig(filepath.Dir(path)); !errors.Is(err, filecheck.ErrNotRegular) {
		t.Errorf("a directory: got %v", err)
	}
	link := filepath.Join(t.TempDir(), "link.json")
	if err := os.Symlink(path, link); err != nil {
		// Windows reports a missing link privilege as ERROR_PRIVILEGE_NOT_HELD, which IsPermission does not match.
		if os.IsPermission(err) || strings.Contains(err.Error(), "privilege") {
			t.Skipf("this host cannot create links: %v", err)
		}
		t.Fatalf("os.Symlink: %v", err)
	}
	if _, err := readNativeConfig(link); err != nil {
		t.Errorf("a link to a regular file: %v", err)
	}
}
