// Configuration refusals: every invalid document is refused with a message
// naming the problem and, for a setting, the setting it refuses.

package gateway

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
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
	tight := map[string]any{"policy_bytes": 2048, "operations": policy.DefaultOperations}
	cases := []struct {
		name     string
		document string
		setting  string
		cause    error
	}{
		{name: "empty file", document: "", cause: errNotJSON, setting: ""},
		{name: "malformed JSON", document: `{"version": 1,`, cause: errNotJSON, setting: ""},
		{name: "not an object", document: `[1]`, cause: errNotObject, setting: ""},
		{name: "null", document: `null`, cause: errNotObject, setting: ""},
		{name: "trailing content", document: valid + ` {}`, cause: errTrailingData, setting: ""},
		{name: "trailing garbage", document: valid + `x`, cause: errTrailingData, setting: ""},
		{name: "repeated member", document: strings.Replace(valid, `"version":1`, `"version":1,"version":1`, 1), cause: errDuplicateMember, setting: ""},
		{name: "repeated nested member", document: strings.Replace(valid, `"listen":`, `"listen":"127.0.0.3:1","listen":`, 1), cause: errDuplicateMember, setting: ""},
		{name: "member in another case", document: strings.Replace(valid, `"version":1`, `"Version":1`, 1), cause: errMemberCase, setting: ""},
		{name: "no version", document: string(configDocument(t, dir, func(s map[string]any) { delete(s, "version") })), cause: errBadVersion, setting: "version"},
		{name: "another version", document: string(configDocument(t, dir, func(s map[string]any) { s["version"] = 2 })), cause: errBadVersion, setting: "version"},
		{name: "version as a string", document: string(configDocument(t, dir, func(s map[string]any) { s["version"] = "1" })), cause: errBadVersion, setting: "version"},
		{name: "legacy Caddy file", document: `{"admin":{"disabled":true},"apps":{"gateway":{}}}`, cause: errLegacyConfig, setting: ""},
		{name: "unknown top-level member", document: string(configDocument(t, dir, func(s map[string]any) { s["admin"] = map[string]any{} })), cause: errUnknownField, setting: ""},
		{name: "unknown setting", document: string(configDocument(t, dir, set("data", "listen_tls", true))), cause: errUnknownField, setting: ""},
		{name: "unknown trust setting", document: string(configDocument(t, dir, func(s map[string]any) {
			raw := gatewaytest.Section(s, "gateway")["jwt"]
			jwt, ok := raw.(map[string]any)
			if !ok {
				t.Fatalf("gateway.jwt is %T, want map[string]any", raw)
			}
			jwt["algorithms"] = []string{"none"}
		})), cause: errUnknownField, setting: ""},
		{name: "wrong type", document: string(configDocument(t, dir, set("data", "max_body_bytes", "1024"))), cause: errWrongType, setting: "data.max_body_bytes"},
		{name: "limit written as zero", document: string(configDocument(t, dir, set("limits", "operations", 0))), cause: errRange, setting: "limits.operations"},
		{name: "ceiling no policy can reach", document: string(configDocument(t, dir, set("limits", "operations", 4096))), cause: errLimitUnreachable, setting: ""},
		{name: "default operations written beyond a smaller policy", document: string(configDocument(t, dir, func(s map[string]any) { s["limits"] = tight })), cause: errLimitUnreachable, setting: ""},
		{name: "default permits written", document: string(configDocument(t, dir, set("limits", "permits", policy.DefaultPermits))), cause: errLimitUnreachable, setting: ""},
		{name: "limit above its maximum", document: string(configDocument(t, dir, set("limits", "rate_counters", 1<<20+1))), cause: errRange, setting: "limits.rate_counters"},
		{name: "fractional number", document: string(configDocument(t, dir, set("gateway", "audit_max_files", 2.5))), cause: errWrongType, setting: "gateway.audit_max_files"},
		{name: "duration as a number", document: string(configDocument(t, dir, set("data", "read_timeout", 10))), cause: errWrongType, setting: "data.read_timeout"},
		{name: "no database", document: string(configDocument(t, dir, remove("gateway", "database"))), cause: errRequired, setting: "gateway.database"},
		{name: "no audit log", document: string(configDocument(t, dir, remove("gateway", "audit_log"))), cause: errRequired, setting: "gateway.audit_log"},
		{name: "no admin address", document: string(configDocument(t, dir, remove("gateway", "admin_listen"))), cause: errRequired, setting: "gateway.admin_listen"},
		{name: "no trust key", document: string(configDocument(t, dir, func(s map[string]any) {
			raw := gatewaytest.Section(s, "gateway")["jwt"]
			jwt, ok := raw.(map[string]any)
			if !ok {
				t.Fatalf("gateway.jwt is %T, want map[string]any", raw)
			}
			delete(jwt, "keys")
		})), cause: errRange, setting: "gateway.jwt.keys"},
		{name: "no trust configuration", document: string(configDocument(t, dir, remove("gateway", "jwt"))), cause: errRequired, setting: "gateway.jwt.issuer"},
		{name: "no data section", document: string(configDocument(t, dir, func(s map[string]any) { delete(s, "data") })), cause: errRequired, setting: "data.listen"},
		{name: "relative database", document: string(configDocument(t, dir, set("gateway", "database", "state.db"))), cause: errRelativePath, setting: "gateway.database"},
		{name: "relative audit log", document: string(configDocument(t, dir, set("gateway", "audit_log", `.\audit.log`))), cause: errRelativePath, setting: "gateway.audit_log"},
		{name: "empty dashboard path", document: string(configDocument(t, dir, set("gateway", "admin_ui", ""))), cause: errRelativePath, setting: "gateway.admin_ui"},
		{name: "host name data address", document: string(configDocument(t, dir, set("data", "listen", "localhost:9480"))), cause: errInvalidListen, setting: "data.listen"},
		{name: "wildcard data address", document: string(configDocument(t, dir, set("data", "listen", "0.0.0.0:9480"))), cause: errInvalidListen, setting: "data.listen"},
		{name: "wildcard IPv6 data address", document: string(configDocument(t, dir, set("data", "listen", "[::]:9480"))), cause: errInvalidListen, setting: "data.listen"},
		{name: "IPv4-mapped wildcard data address", document: string(configDocument(t, dir, set("data", "listen", "[::ffff:0.0.0.0]:9480"))), cause: errInvalidListen, setting: "data.listen"},
		{name: "data address without a port", document: string(configDocument(t, dir, set("data", "listen", "127.0.0.2"))), cause: errInvalidListen, setting: "data.listen"},
		{name: "data address with port zero", document: string(configDocument(t, dir, set("data", "listen", "127.0.0.2:0"))), cause: errInvalidListen, setting: "data.listen"},
		{name: "multicast data address", document: string(configDocument(t, dir, set("data", "listen", "224.0.0.1:9480"))), cause: errInvalidListen, setting: "data.listen"},
		{name: "data and admin on one address", document: string(configDocument(t, dir, set("data", "listen", "127.0.0.1:9440"))), cause: errSharedListen, setting: "gateway.admin_listen"},
		{name: "data and admin on one IPv4-mapped address", document: string(configDocument(t, dir, set("data", "listen", "[::ffff:127.0.0.1]:9440"))), cause: errSharedListen, setting: "gateway.admin_listen"},
		{name: "metrics on the data port of every interface", document: string(configDocument(t, dir, func(s map[string]any) {
			gatewaytest.Section(s, "data")["listen"] = "0.0.0.0:9450"
			gatewaytest.Section(s, "data")["listen_all_interfaces"] = true
		})), cause: errSharedListen, setting: "gateway.metrics_listen"},
		{name: "metrics on the admin port under the IPv6 wildcard", document: string(configDocument(t, dir, func(s map[string]any) {
			gatewaytest.Section(s, "gateway")["metrics_listen"] = "[::]:9440"
			gatewaytest.Section(s, "gateway")["metrics_listen_any"] = true
		})), cause: errSharedListen, setting: "gateway.metrics_listen"},
		{name: "relative identity key", document: string(configDocument(t, dir, set("upstream", "identity_key", "identity.pem"))), cause: errRelativePath, setting: "upstream.identity_key"},
		{name: "unset environment variable", document: string(configDocument(t, dir, set("data", "listen", "${APIWARD_TEST_UNSET}"))), cause: errUnsetEnv, setting: "data.listen"},
		{name: "malformed reference", document: string(configDocument(t, dir, set("gateway", "audit_log", "/${1x}/audit.log"))), cause: errBadReference, setting: "gateway.audit_log"},
		{name: "invalid duration", document: string(configDocument(t, dir, set("upstream", "dial_timeout", "2 seconds"))), cause: errInvalidDuration, setting: "upstream.dial_timeout"},
		{name: "day duration", document: string(configDocument(t, dir, set("gateway", "admin_session_lifetime", "1d"))), cause: errInvalidDuration, setting: "gateway.admin_session_lifetime"},
		{name: "zero timeout", document: string(configDocument(t, dir, set("data", "write_timeout", "0s"))), cause: errRange, setting: "data.write_timeout"},
		{name: "negative timeout", document: string(configDocument(t, dir, set("upstream", "read_idle_timeout", "-5s"))), cause: errRange, setting: "upstream.read_idle_timeout"},
		{name: "timeout too long", document: string(configDocument(t, dir, set("upstream", "response_header_timeout", "6m"))), cause: errRange, setting: "upstream.response_header_timeout"},
		{name: "idle timeout too long", document: string(configDocument(t, dir, set("data", "idle_timeout", "11m"))), cause: errRange, setting: "data.idle_timeout"},
		{name: "admission wait too short", document: string(configDocument(t, dir, set("gateway", "audit_timeout", "10ms"))), cause: errRange, setting: "gateway.audit_timeout"},
		{name: "no administrator sessions", document: string(configDocument(t, dir, set("gateway", "admin_sessions", 0))), cause: errRange, setting: "gateway.admin_sessions"},
		{name: "administrator sessions past the bound", document: string(configDocument(t, dir, set("gateway", "admin_sessions", 65))), cause: errRange, setting: "gateway.admin_sessions"},
		{name: "session idle too short", document: string(configDocument(t, dir, set("gateway", "admin_idle_timeout", "500ms"))), cause: errRange, setting: "gateway.admin_idle_timeout"},
		{name: "header before the whole request", document: string(configDocument(t, dir, func(s map[string]any) {
			gatewaytest.Section(s, "data")["read_header_timeout"] = "20s"
			gatewaytest.Section(s, "data")["read_timeout"] = "10s"
		})), cause: errTimeoutOrder, setting: "data.read_header_timeout"},
		{name: "zero body ceiling", document: string(configDocument(t, dir, set("data", "max_body_bytes", 0))), cause: errRange, setting: "data.max_body_bytes"},
		{name: "body ceiling above the compiler's", document: string(configDocument(t, dir, set("data", "max_body_bytes", 1<<20+1))), cause: errRange, setting: "data.max_body_bytes"},
		{name: "header limit too small", document: string(configDocument(t, dir, set("data", "max_header_bytes", 4096))), cause: errRange, setting: "data.max_header_bytes"},
		{name: "zero audit file size", document: string(configDocument(t, dir, set("gateway", "audit_max_bytes", 0))), cause: errRange, setting: "gateway.audit_max_bytes"},
		{name: "one audit file", document: string(configDocument(t, dir, set("gateway", "audit_max_files", 1))), cause: errRange, setting: "gateway.audit_max_files"},
		{name: "removed website setting", document: string(configDocument(t, dir, set("data", "website", t.TempDir()))), cause: errUnknownField, setting: ""},
		{name: "TLS profile file missing", document: string(configDocument(t, dir, set("upstream", "tls_profiles", []any{map[string]any{"id": "fetch", "ca_file": filepath.Join(dir, "none.pem")}}))), cause: fs.ErrNotExist, setting: ""},
	}
	cases = append(cases, []struct {
		name     string
		document string
		setting  string
		cause    error
	}{
		{name: "identity key and its opt-out", document: string(configDocument(t, dir, func(s map[string]any) {
			gatewaytest.Section(s, "upstream")["identity_key"] = filepath.Join(dir, "identity.pem")
			gatewaytest.Section(s, "upstream")["unsigned_identity"] = true
		})), cause: errMutuallyExclusive, setting: "upstream.identity_key"},
		{name: "ignored read outside the Admin API", document: string(configDocument(t, dir, set("gateway", "audit_ignore_reads", []any{"/healthz"}))), cause: errIgnoredRead, setting: "gateway.audit_ignore_reads"},
		{name: "compressed audit log name", document: string(configDocument(t, dir, set("gateway", "audit_log", filepath.Join(dir, "audit.log.gz")))), cause: errAuditName, setting: "gateway.audit_log"},
		{name: "reserve audit log name", document: string(configDocument(t, dir, set("gateway", "audit_log", filepath.Join(dir, "audit.reserve")))), cause: errAuditName, setting: "gateway.audit_log"},
		{name: "tombstone audit log name", document: string(configDocument(t, dir, set("gateway", "audit_log", filepath.Join(dir, "audit.log.evicted")))), cause: errAuditName, setting: "gateway.audit_log"},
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
			if !errors.Is(err, tc.cause) {
				t.Fatalf("got %v, want an error matching %v", err, tc.cause)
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

func TestRefusalUnwrapNonNil(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	document := configDocument(t, dir, func(s map[string]any) {
		gatewaytest.Section(s, "data")["trusted_proxies"] = []any{"proxy.test"}
	})
	_, err := parseConfig(document)
	if err == nil {
		t.Fatal("an invalid trusted proxy was accepted")
	}
	for _, tc := range []struct {
		name    string
		wrapped error
	}{
		{"trusted proxies", err},
		{"setting without its message", &settingError{cause: errInvalidDuration}},
		{"config without its cause", configCause{err: errNotJSON}},
		{"config without its message", configCause{cause: errNotJSON}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wrapper, ok := tc.wrapped.(interface{ Unwrap() []error })
			if !ok {
				t.Fatalf("%T has no Unwrap() []error", tc.wrapped)
			}
			children := wrapper.Unwrap()
			if len(children) == 0 {
				t.Fatal("Unwrap returned no error")
			}
			for i, child := range children {
				if child == nil {
					t.Errorf("Unwrap child %d is nil", i)
				}
			}
		})
	}
}

func TestDurationRefusalRedactsValue(t *testing.T) {
	// Serial: sets APIWARD_TEST_DURATION for the whole process.
	t.Setenv("APIWARD_TEST_DURATION", "duration-secret-value")
	dir := t.TempDir()
	document := configDocument(t, dir, func(s map[string]any) {
		gatewaytest.Section(s, "upstream")["dial_timeout"] = "${APIWARD_TEST_DURATION}"
	})
	_, err := parseConfig(document)
	if !errors.Is(err, errInvalidDuration) {
		t.Fatalf("got %v, want an error matching %v", err, errInvalidDuration)
	}
	want := `upstream.dial_timeout is not a valid duration such as "5s"`
	if got := err.Error(); got != want {
		t.Fatalf("error %q, want %q", got, want)
	}
}

func TestListenRefusalRedactsValue(t *testing.T) {
	// Serial: sets APIWARD_TEST_LISTEN for the whole process.
	t.Setenv("APIWARD_TEST_LISTEN", "listen-secret-value")
	dir := t.TempDir()
	t.Run("data.listen", func(t *testing.T) {
		document := configDocument(t, dir, func(s map[string]any) {
			gatewaytest.Section(s, "data")["listen"] = "${APIWARD_TEST_LISTEN}"
		})
		_, err := parseConfig(document)
		if !errors.Is(err, errInvalidListen) {
			t.Fatalf("got %v, want an error matching %v", err, errInvalidListen)
		}
		want := "data.listen must be a literal IP address of one interface with a port (all interfaces only with data.listen_all_interfaces)"
		if got := err.Error(); got != want {
			t.Fatalf("error %q, want %q", got, want)
		}
	})
	t.Run("gateway.admin_listen", func(t *testing.T) {
		document := configDocument(t, dir, func(s map[string]any) {
			gatewaytest.Section(s, "gateway")["admin_listen"] = "${APIWARD_TEST_LISTEN}"
		})
		cfg, err := parseConfig(document)
		if err != nil {
			t.Fatalf("parseConfig: %v", err)
		}
		err = cfg.controller.Check()
		if !errors.Is(err, controller.ErrAdminListen) {
			t.Fatalf("got %v, want an error matching %v", err, controller.ErrAdminListen)
		}
		want := "admin_listen must be a literal loopback address with a port"
		if got := err.Error(); got != want {
			t.Fatalf("error %q, want %q", got, want)
		}
	})
	t.Run("data.trusted_proxies", func(t *testing.T) {
		document := configDocument(t, dir, func(s map[string]any) {
			gatewaytest.Section(s, "data")["trusted_proxies"] = []any{"${APIWARD_TEST_LISTEN}"}
		})
		_, err := parseConfig(document)
		if got := refused(err); got != "data.trusted_proxies" {
			t.Fatalf("refused setting %q, want data.trusted_proxies (%v)", got, err)
		}
		want := "data.trusted_proxies: entry 0 is not an IP address or CIDR prefix"
		if got := err.Error(); got != want {
			t.Fatalf("error %q, want %q", got, want)
		}
	})
	t.Run("gateway.admin_ui", func(t *testing.T) {
		_, _, err := dashboardFiles(filepath.Join(dir, "admin-ui-secret"), nil)
		if !errors.Is(err, errAdminUI) {
			t.Fatalf("got %v, want %v", err, errAdminUI)
		}
		want := "admin_ui must be a directory holding index.html"
		if got := err.Error(); got != want {
			t.Fatalf("error %q, want %q", got, want)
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
