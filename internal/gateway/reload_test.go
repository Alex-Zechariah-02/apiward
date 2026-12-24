// The keys reload: the start's checks, and only reloadable settings applied.

package gateway

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
)

// Every reloadable name is a path of JSON tags in nativeFile, so the list
// cannot drift from the configuration structure restartOnly reads.
func TestReloadableSettingsAreNativeTags(t *testing.T) {
	t.Parallel()
	fieldType := func(typ reflect.Type, tag string) (reflect.Type, bool) {
		if typ.Kind() != reflect.Struct {
			return nil, false
		}
		for field := range typ.Fields() {
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name == tag {
				return field.Type, true
			}
		}
		return nil, false
	}
	for _, setting := range reloadableSettings() {
		typ := reflect.TypeFor[nativeFile]()
		found := true
		for part := range strings.SplitSeq(setting, ".") {
			typ, found = fieldType(typ, part)
			if !found {
				break
			}
			if typ.Kind() == reflect.Pointer {
				typ = typ.Elem()
			}
		}
		if !found {
			t.Errorf("reloadable setting %q is not a JSON tag path of nativeFile", setting)
		}
	}
}

// A reload takes a changed key list; a changed restart-only setting is
// refused by name, and a file that is no longer a regular file is refused as
// at start.
func TestKeysReloadScope(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	save := func(change func(gateway, data map[string]any)) {
		t.Helper()
		document := configDocument(t, dir, func(s map[string]any) {
			gatewaytest.Section(s, "upstream")["unsigned_identity"] = true
			change(gatewaytest.Section(s, "gateway"), gatewaytest.Section(s, "data"))
		})
		if err := os.WriteFile(path, document, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	save(func(map[string]any, map[string]any) {})
	settings, err := LoadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	reload := settings.native.controller.ReloadKeys

	save(func(g, _ map[string]any) {
		jwt, ok := g["jwt"].(map[string]any)
		if !ok {
			t.Fatalf("jwt settings %#v, want an object", g["jwt"])
		}
		keys, ok := jwt["keys"].([]pipeline.VerificationKey)
		if !ok {
			t.Fatalf("jwt keys %#v, want verification keys", jwt["keys"])
		}
		jwt["keys"] = append(keys, pipeline.VerificationKey{Kid: "test-b", PublicKeyFile: filepath.Join(dir, "second.pem")})
	})
	read, err := reload()
	if err != nil || len(read.Trust.Keys) != 2 {
		t.Fatalf("key list change: %v %v", read.Trust.Keys, err)
	}
	document, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The record names the file and its bytes as this reload read them.
	digest := sha256.Sum256(document)
	if r := read.Record; r.Kind != "gateway.reloaded" || r.File != path || r.Digest != hex.EncodeToString(digest[:]) || len(r.ResolvedDigest) != 2*sha256.Size {
		t.Fatalf("reload record %+v", r)
	}

	save(func(_, d map[string]any) {
		d["listen"] = "127.0.0.3:9480"
		d["max_body_bytes"] = 1024
	})
	// Applied, with the restart-only settings named as a warning.
	if read, err := reload(); err != nil || len(read.Warnings) != 1 || !strings.Contains(read.Warnings[0], "only at a restart: data.listen, data.max_body_bytes") {
		t.Fatalf("restart-only change: %v %v", read.Warnings, err)
	}

	save(func(map[string]any, map[string]any) {})
	moved := filepath.Join(dir, "moved.json")
	if err := os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, path); err != nil {
		t.Skipf("this host cannot create links: %v", err)
	}
	// A link to a regular file is read, as a container's mounted
	// configuration is.
	if _, err := reload(); err != nil {
		t.Fatalf("settings file behind a link: %v", err)
	}
}

// A reload reads the identity signing key too, so a damaged key file refuses
// the reload instead of switching to bad material.
func TestKeysReloadChecksIdentityKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	identity := identityFixture(t, dir)
	path := filepath.Join(dir, "settings.json")
	document := configDocument(t, dir, func(s map[string]any) { gatewaytest.Section(s, "upstream")["identity_key"] = identity })
	if err := os.WriteFile(path, document, 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err := LoadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(identity, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := settings.native.controller.ReloadKeys(); err == nil {
		t.Fatal("reload with a damaged identity key file succeeded, want refusal")
	}
}

// identityFixture writes a new identity signing key in dir and returns its path.
func identityFixture(t *testing.T, dir string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(dir, "identity.pem")
	if err := os.WriteFile(identity, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return identity
}

// Whether identity headers are signed changes only at a restart: a reload
// after either switch reads no signer and names the setting.
func TestKeysReloadKeepsSigningMode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	identity := identityFixture(t, dir)
	signed := func(s map[string]any) { gatewaytest.Section(s, "upstream")["identity_key"] = identity }
	unsigned := func(s map[string]any) { gatewaytest.Section(s, "upstream")["unsigned_identity"] = true }
	for _, tc := range []struct {
		name          string
		before, after func(map[string]any)
	}{
		{"signed to unsigned", signed, unsigned},
		{"unsigned to signed", unsigned, signed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "settings.json")
			if err := os.WriteFile(path, configDocument(t, dir, tc.before), 0o600); err != nil {
				t.Fatal(err)
			}
			settings, err := LoadSettings(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, configDocument(t, dir, tc.after), 0o600); err != nil {
				t.Fatal(err)
			}
			reload, err := settings.native.controller.ReloadKeys()
			if err != nil || reload.Signer != nil || len(reload.Warnings) != 1 || !strings.Contains(reload.Warnings[0], "only at a restart: upstream.unsigned_identity") {
				t.Fatalf("reload: signer %v, warnings %v, %v", reload.Signer, reload.Warnings, err)
			}
		})
	}
}
