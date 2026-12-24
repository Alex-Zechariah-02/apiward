// A keys reload keeps the identity key of the database in use when the
// settings name another database, which takes effect only at a restart.

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

func TestKeysReloadKeepsDefaultIdentityKey(t *testing.T) {
	t.Parallel()
	dir, other := t.TempDir(), t.TempDir()
	for _, folder := range []string{dir, other} {
		writeCertificate(t, filepath.Join(folder, "identity.crt"), filepath.Join(folder, identityFile), "127.0.0.1", 1)
	}
	path := filepath.Join(dir, "settings.json")
	save := func(database string) {
		t.Helper()
		document := configDocument(t, dir, func(s map[string]any) { gatewaytest.Section(s, "gateway")["database"] = database })
		if err := os.WriteFile(path, document, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	save(filepath.Join(dir, "state.db"))
	settings, err := LoadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	save(filepath.Join(other, "state.db"))
	read, err := settings.native.controller.ReloadKeys()
	if err != nil {
		t.Fatal(err)
	}
	if read.Signer == nil || read.Signer.KeyID() != settings.native.signer.KeyID() {
		t.Error("the reload took the identity key beside the database left for a restart")
	}
	if len(read.Warnings) != 1 || !strings.Contains(read.Warnings[0], "gateway.database") {
		t.Errorf("warnings %v, want one that names gateway.database", read.Warnings)
	}
}

// Only a key file that is not there at all leaves the key to install: a link
// to a missing file is refused as any damaged key is.
func TestDanglingIdentityLinkIsRefused(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if signer, err := loadIdentity(filepath.Join(dir, "absent.pem")); signer != nil || err != nil {
		t.Fatalf("absent key file: %v, %v", signer, err)
	}
	link := filepath.Join(dir, "link.pem")
	if err := os.Symlink(filepath.Join(dir, "gone.pem"), link); err != nil {
		t.Skipf("this host cannot create links: %v", err)
	}
	if _, err := loadIdentity(link); err == nil {
		t.Fatal("a link to a missing key file was read as no key")
	}
}
