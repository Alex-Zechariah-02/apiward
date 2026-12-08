// Configuration refusals: every invalid document is refused with a message
// naming the problem and, for a setting, the setting it refuses.

package gateway

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// Everything that is not exactly a valid native configuration is refused
// with a message that names the problem: no setting falls back to a default
// when it is written with an invalid value.
func TestNativeConfigRefusals(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	set := func(object, name string, value any) func(map[string]any) {
		return func(s map[string]any) { gatewaytest.Section(s, object)[name] = value }
	}
	remove := func(object, name string) func(map[string]any) {
		return func(s map[string]any) { delete(gatewaytest.Section(s, object), name) }
	}
	valid := string(configDocument(t, dir, nil))
	cases := []struct {
		name     string
		document string
		cause    string
		setting  string
	}{
		{"empty file", "", "not valid JSON", ""},
		{"malformed JSON", `{"version": 1,`, "not valid JSON", ""},
		{"not an object", `[1]`, "not a JSON object", ""},
		{"null", `null`, "not a JSON object", ""},
		{"trailing content", valid + ` {}`, "data after the JSON value", ""},
		{"trailing garbage", valid + `x`, "data after the JSON value", ""},
		{"repeated member", strings.Replace(valid, `"version":1`, `"version":1,"version":1`, 1), `member "version" is repeated`, ""},
		{"repeated nested member", strings.Replace(valid, `"listen":`, `"listen":"127.0.0.3:1","listen":`, 1), `member "listen" is repeated`, ""},
		{"member in another case", strings.Replace(valid, `"version":1`, `"Version":1`, 1), "lower-case", ""},
		{"no version", string(configDocument(t, dir, func(s map[string]any) { delete(s, "version") })), "version must be 1", "version"},
		{"another version", string(configDocument(t, dir, func(s map[string]any) { s["version"] = 2 })), "version must be 1", "version"},
		{"version as a string", string(configDocument(t, dir, func(s map[string]any) { s["version"] = "1" })), "version must be 1", "version"},
		{"legacy Caddy file", `{"admin":{"disabled":true},"apps":{"gateway":{}}}`, "Caddy configuration", ""},
		{"unknown top-level member", string(configDocument(t, dir, func(s map[string]any) { s["admin"] = map[string]any{} })), `unknown field "admin"`, ""},
		{"unknown setting", string(configDocument(t, dir, set("data", "listen_tls", true))), `unknown field "listen_tls"`, ""},
		{"unknown trust setting", string(configDocument(t, dir, func(s map[string]any) {
			raw := gatewaytest.Section(s, "gateway")["jwt"]
			jwt, ok := raw.(map[string]any)
			if !ok {
				t.Fatalf("gateway.jwt is %T, want map[string]any", raw)
			}
			jwt["algorithms"] = []string{"none"}
		})), `unknown field "algorithms"`, ""},
		{"wrong type", string(configDocument(t, dir, set("data", "max_body_bytes", "1024"))), "data.max_body_bytes: a JSON string is not a valid value", "data.max_body_bytes"},
		{"limit written as zero", string(configDocument(t, dir, set("limits", "operations", 0))), "limits.operations must be 1 to 4096", "limits.operations"},
		{"ceiling no policy can reach", string(configDocument(t, dir, set("limits", "operations", 4096))), "cannot be reached within limits.policy_bytes", ""},
		{"limit above its maximum", string(configDocument(t, dir, set("limits", "rate_counters", 1<<20+1))), "limits.rate_counters must be 1 to 1048576", "limits.rate_counters"},
		{"fractional number", string(configDocument(t, dir, set("gateway", "audit_max_files", 2.5))), "gateway.audit_max_files", "gateway.audit_max_files"},
		{"duration as a number", string(configDocument(t, dir, set("data", "read_timeout", 10))), "data.read_timeout", "data.read_timeout"},
		{"no database", string(configDocument(t, dir, remove("gateway", "database"))), "gateway.database is required", "gateway.database"},
		{"no audit log", string(configDocument(t, dir, remove("gateway", "audit_log"))), "gateway.audit_log is required", "gateway.audit_log"},
		{"no admin address", string(configDocument(t, dir, remove("gateway", "admin_listen"))), "gateway.admin_listen is required", "gateway.admin_listen"},
		{"no trust key", string(configDocument(t, dir, func(s map[string]any) {
			raw := gatewaytest.Section(s, "gateway")["jwt"]
			jwt, ok := raw.(map[string]any)
			if !ok {
				t.Fatalf("gateway.jwt is %T, want map[string]any", raw)
			}
			delete(jwt, "keys")
		})), "gateway.jwt.keys must contain", "gateway.jwt.keys"},
		{"no trust configuration", string(configDocument(t, dir, remove("gateway", "jwt"))), "gateway.jwt.issuer is required", "gateway.jwt.issuer"},
		{"no data section", string(configDocument(t, dir, func(s map[string]any) { delete(s, "data") })), "data.listen is required", "data.listen"},
		{"relative database", string(configDocument(t, dir, set("gateway", "database", "state.db"))), "gateway.database must be an absolute path", "gateway.database"},
		{"relative audit log", string(configDocument(t, dir, set("gateway", "audit_log", `.\audit.log`))), "gateway.audit_log must be an absolute path", "gateway.audit_log"},
		{"empty dashboard path", string(configDocument(t, dir, set("gateway", "admin_ui", ""))), "gateway.admin_ui must be an absolute path", "gateway.admin_ui"},
		{"host name data address", string(configDocument(t, dir, set("data", "listen", "localhost:9480"))), "data.listen", "data.listen"},
		{"wildcard data address", string(configDocument(t, dir, set("data", "listen", "0.0.0.0:9480"))), "data.listen", "data.listen"},
		{"wildcard IPv6 data address", string(configDocument(t, dir, set("data", "listen", "[::]:9480"))), "data.listen", "data.listen"},
		{"IPv4-mapped wildcard data address", string(configDocument(t, dir, set("data", "listen", "[::ffff:0.0.0.0]:9480"))), "data.listen", "data.listen"},
		{"data address without a port", string(configDocument(t, dir, set("data", "listen", "127.0.0.2"))), "data.listen", "data.listen"},
		{"data address with port zero", string(configDocument(t, dir, set("data", "listen", "127.0.0.2:0"))), "data.listen", "data.listen"},
		{"multicast data address", string(configDocument(t, dir, set("data", "listen", "224.0.0.1:9480"))), "data.listen", "data.listen"},
		{"data and admin on one address", string(configDocument(t, dir, set("data", "listen", "127.0.0.1:9440"))), "must not share an address and port", "gateway.admin_listen"},
		{"data and admin on one IPv4-mapped address", string(configDocument(t, dir, set("data", "listen", "[::ffff:127.0.0.1]:9440"))), "must not share an address and port", "gateway.admin_listen"},
		{"metrics on the data port of every interface", string(configDocument(t, dir, func(s map[string]any) {
			gatewaytest.Section(s, "data")["listen"] = "0.0.0.0:9450"
			gatewaytest.Section(s, "data")["listen_all_interfaces"] = true
		})), "data.listen and gateway.metrics_listen must not share", "gateway.metrics_listen"},
		{"metrics on the admin port under the IPv6 wildcard", string(configDocument(t, dir, func(s map[string]any) {
			gatewaytest.Section(s, "gateway")["metrics_listen"] = "[::]:9440"
			gatewaytest.Section(s, "gateway")["metrics_listen_any"] = true
		})), "gateway.admin_listen and gateway.metrics_listen must not share", "gateway.metrics_listen"},
		{"relative identity key", string(configDocument(t, dir, set("upstream", "identity_key", "identity.pem"))), "upstream.identity_key must be an absolute path", "upstream.identity_key"},
		{"unset environment variable", string(configDocument(t, dir, set("data", "listen", "${APIWARD_TEST_UNSET}"))), "data.listen: the environment variable APIWARD_TEST_UNSET is not set", "data.listen"},
		{"malformed reference", string(configDocument(t, dir, set("gateway", "audit_log", "/${1x}/audit.log"))), "gateway.audit_log: a ${ must start a reference", "gateway.audit_log"},
		{"invalid duration", string(configDocument(t, dir, set("upstream", "dial_timeout", "2 seconds"))), `upstream.dial_timeout: "2 seconds" is not a duration`, "upstream.dial_timeout"},
		{"day duration", string(configDocument(t, dir, set("gateway", "admin_session_lifetime", "1d"))), "gateway.admin_session_lifetime", "gateway.admin_session_lifetime"},
		{"zero timeout", string(configDocument(t, dir, set("data", "write_timeout", "0s"))), "data.write_timeout must be 1s to 10m0s", "data.write_timeout"},
		{"negative timeout", string(configDocument(t, dir, set("upstream", "read_idle_timeout", "-5s"))), "upstream.read_idle_timeout must be 1s to 5m0s", "upstream.read_idle_timeout"},
		{"timeout too long", string(configDocument(t, dir, set("upstream", "response_header_timeout", "6m"))), "upstream.response_header_timeout must be 1s to 5m0s", "upstream.response_header_timeout"},
		{"idle timeout too long", string(configDocument(t, dir, set("data", "idle_timeout", "11m"))), "data.idle_timeout must be 1s to 10m0s", "data.idle_timeout"},
		{"admission wait too short", string(configDocument(t, dir, set("gateway", "audit_timeout", "10ms"))), "gateway.audit_timeout must be 100ms to 30s", "gateway.audit_timeout"},
		{"no administrator sessions", string(configDocument(t, dir, set("gateway", "admin_sessions", 0))), "gateway.admin_sessions must be 1 to 64", "gateway.admin_sessions"},
		{"administrator sessions past the bound", string(configDocument(t, dir, set("gateway", "admin_sessions", 65))), "gateway.admin_sessions must be 1 to 64", "gateway.admin_sessions"},
		{"session idle too short", string(configDocument(t, dir, set("gateway", "admin_idle_timeout", "500ms"))), "gateway.admin_idle_timeout must be 1s to 24h0m0s", "gateway.admin_idle_timeout"},
		{"header before the whole request", string(configDocument(t, dir, func(s map[string]any) {
			gatewaytest.Section(s, "data")["read_header_timeout"] = "20s"
			gatewaytest.Section(s, "data")["read_timeout"] = "10s"
		})), "data.read_header_timeout must not exceed data.read_timeout", "data.read_header_timeout"},
		{"zero body ceiling", string(configDocument(t, dir, set("data", "max_body_bytes", 0))), "data.max_body_bytes must be 1 to 1048576", "data.max_body_bytes"},
		{"body ceiling above the compiler's", string(configDocument(t, dir, set("data", "max_body_bytes", 1<<20+1))), "data.max_body_bytes must be 1 to 1048576", "data.max_body_bytes"},
		{"header limit too small", string(configDocument(t, dir, set("data", "max_header_bytes", 4096))), "data.max_header_bytes must be 8192 to 1048576", "data.max_header_bytes"},
		{"zero audit file size", string(configDocument(t, dir, set("gateway", "audit_max_bytes", 0))), "gateway.audit_max_bytes must be", "gateway.audit_max_bytes"},
		{"one audit file", string(configDocument(t, dir, set("gateway", "audit_max_files", 1))), "gateway.audit_max_files must be 2 to 1000", "gateway.audit_max_files"},
		{"removed website setting", string(configDocument(t, dir, set("data", "website", t.TempDir()))), `unknown field "website"`, ""},
		{"TLS profile file missing", string(configDocument(t, dir, set("upstream", "tls_profiles", []any{map[string]any{"id": "fetch", "ca_file": filepath.Join(dir, "none.pem")}}))), `upstream TLS profile "fetch": ca_file`, ""},
	}
	cases = append(cases, []struct{ name, document, cause, setting string }{
		{"identity key and its opt-out", string(configDocument(t, dir, func(s map[string]any) {
			gatewaytest.Section(s, "upstream")["identity_key"] = filepath.Join(dir, "identity.pem")
			gatewaytest.Section(s, "upstream")["unsigned_identity"] = true
		})), "exclude each other", "upstream.identity_key"},
		{"ignored read outside the Admin API", string(configDocument(t, dir, set("gateway", "audit_ignore_reads", []any{"/healthz"}))), "gateway.audit_ignore_reads", "gateway.audit_ignore_reads"},
		{"compressed audit log name", string(configDocument(t, dir, set("gateway", "audit_log", filepath.Join(dir, "audit.log.gz")))), "gateway.audit_log: the file name must not end with \".gz\"", "gateway.audit_log"},
		{"reserve audit log name", string(configDocument(t, dir, set("gateway", "audit_log", filepath.Join(dir, "audit.reserve")))), "gateway.audit_log: the file name must not end with \".reserve\"", "gateway.audit_log"},
		{"tombstone audit log name", string(configDocument(t, dir, set("gateway", "audit_log", filepath.Join(dir, "audit.log.evicted")))), "gateway.audit_log: the file name must not end with \".evicted\"", "gateway.audit_log"},
	}...)
	// Without a key file the configuration serves only with the explicit
	// opt-out; operator commands, which create the key, still read it.
	t.Run("identity key missing", func(t *testing.T) {
		missing, err := parseConfig(configDocument(t, dir, nil))
		if err != nil || !errors.Is(missing.requireIdentity(), errIdentityMissing) {
			t.Fatalf("without a key: %v, %v", err, missing.requireIdentity())
		}
		unsigned, err := parseConfig(configDocument(t, dir, set("upstream", "unsigned_identity", true)))
		if err != nil || unsigned.requireIdentity() != nil {
			t.Fatalf("with the opt-out: %v, %v", err, unsigned.requireIdentity())
		}
	})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseConfig([]byte(tc.document))
			if err == nil || !strings.Contains(err.Error(), tc.cause) {
				t.Fatalf("got %v, want an error with %q", err, tc.cause)
			}
			if got := refused(err); got != tc.setting {
				t.Fatalf("refused setting %q, want %q (%v)", got, tc.setting, err)
			}
		})
	}

	t.Run("file larger than the bound", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "large.json")
		padded := strings.Replace(valid, `"version":1`, `"version":1`+strings.Repeat(" ", maxConfigBytes), 1)
		if err := os.WriteFile(path, []byte(padded), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadNativeConfig(path); !errors.Is(err, filecheck.ErrTooLarge) {
			t.Fatalf("got %v", err)
		}
	})
}

// refused names the setting err refuses, or "" when err names none.
func refused(err error) string {
	refusal, ok := errors.AsType[*settingError](err)
	if !ok {
		return ""
	}
	return refusal.setting
}
