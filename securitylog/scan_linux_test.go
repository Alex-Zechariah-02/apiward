// A listing of an open folder on Linux, where another folder can take the path of an
// open one. Windows refuses that rename.

package securitylog

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestScanStaysInTheOpenFolder(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "archive")
	write := func(name string) error {
		return errors.Join(os.Mkdir(dir, 0o700), os.WriteFile(filepath.Join(dir, name), []byte("text"), 0o600))
	}
	if err := write("audit.log.1"); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Rename(dir, dir+"-aside"), write("audit.log.2")); err != nil {
		t.Fatal(err)
	}
	files, err := ScanIn(root, "audit.log")
	if err := errors.Join(err, root.Close()); err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Name != "audit.log.1" || files[0].Bytes != 4 {
		t.Errorf("listed %v, want audit.log.1 of the open folder with 4 bytes", files)
	}
}
