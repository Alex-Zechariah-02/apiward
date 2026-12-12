// The health and jwks commands read the configuration file and ask the
// configured listener themselves, without starting a gateway.

package gateway

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// The health command reads the configuration file alone: an unreadable
// identity key and a missing TLS profile file do not stop it asking. The
// jwks command refuses when signing is turned off.
func TestHealthCommand(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	broken := filepath.Join(dir, "identity.pem")
	if err := os.WriteFile(broken, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	document := configDocument(t, dir, func(s map[string]any) {
		gatewaytest.Section(s, "gateway")["metrics_listen"] = "127.0.0.1:1"
		gatewaytest.Section(s, "upstream")["identity_key"] = broken
		gatewaytest.Section(s, "upstream")["tls_profiles"] = []any{map[string]any{"id": "fetch", "ca_file": filepath.Join(dir, "none.pem")}}
	})
	if err := os.WriteFile(path, document, 0o600); err != nil {
		t.Fatal(err)
	}
	var logs gatewaytest.LogBuffer
	if code := checkHealth(path, slog.New(slog.NewJSONHandler(&logs, nil))); code != exitFailed || !strings.Contains(logs.String(), `"msg":"not ready"`) {
		t.Fatalf("exit %d: %s", code, logs.String())
	}
	// The jwks command reads the same file; with signing turned off it has
	// no key set to print and refuses rather than print nothing.
	unsigned := configDocument(t, dir, func(s map[string]any) { gatewaytest.Section(s, "upstream")["unsigned_identity"] = true })
	if err := os.WriteFile(path, unsigned, 0o600); err != nil {
		t.Fatal(err)
	}
	var refused gatewaytest.LogBuffer
	if code := printJWKS(path, slog.New(slog.NewJSONHandler(&refused, nil))); code != exitFailed || !strings.Contains(refused.String(), "unsigned_identity is set") {
		t.Fatalf("jwks with signing off: exit %d: %s", code, refused.String())
	}
}

// The health command asks the configured listener itself: a redirect is
// its answer, not a place to follow to a ready-looking page.
func TestHealthCommandKeepsRedirect(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	document := configDocument(t, dir, func(s map[string]any) {
		gatewaytest.Section(s, "gateway")["metrics_listen"] = server.Listener.Addr().String()
	})
	if err := os.WriteFile(path, document, 0o600); err != nil {
		t.Fatal(err)
	}
	var logs gatewaytest.LogBuffer
	if code := checkHealth(path, slog.New(slog.NewJSONHandler(&logs, nil))); code != exitFailed || !strings.Contains(logs.String(), `"status":302`) {
		t.Fatalf("exit %d: %s", code, logs.String())
	}
}
