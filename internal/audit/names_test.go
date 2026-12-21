// Tests of the rotated-file listing: only regular files named as rotated
// files of the log are listed.

package audit

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestListRotatedSkipsNonRegularEntries(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "audit.log.2"), []byte("rotated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "audit.log.3"), 0o700); err != nil {
		t.Fatal(err)
	}
	files, err := securitylog.Scan(dir, "audit.log")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Name != "audit.log.2" {
		t.Fatalf("listed %+v, want only the regular file audit.log.2", files)
	}
}
