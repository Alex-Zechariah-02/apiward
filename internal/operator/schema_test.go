// An operator must see the version refusal before attempting an audit write.
package operator

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

func TestOperatorSchema(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(path, []byte("{\"schema\":11}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Database: filepath.Join(dir, "state.db"), AuditLog: path, AuditMaxBytes: audit.DefaultAuditBytes, AuditMaxFiles: 4, Signer: func() (audit.Signer, error) { return nil, nil }}
	code, err := Run("install", cfg, map[string]string{"admin": "ops", "config": filepath.Join(dir, "settings.json")})
	want := "security log " + path + " has schema 11, which this version cannot continue"
	if code != 1 || err == nil || err.Error() != want {
		t.Fatalf("install returned %d %v, want %s", code, err, want)
	}
}
