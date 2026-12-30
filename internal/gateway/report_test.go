// Every setting is either named at start when it weakens protection, or
// decided here not to: a new setting fails this test until it is decided.

package gateway

import (
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// weakened gives, for each setting a start warns about, the values of
// settings that weaken protection.
func weakened() map[string][]map[string]any {
	return map[string][]map[string]any{
		"data.listen_all_interfaces":       {{"data.listen": "0.0.0.0:9480", "data.listen_all_interfaces": true}},
		"data.tls":                         {{"data.listen": "192.0.2.1:9480"}},
		"data.trusted_proxies":             {{"data.trusted_proxies": []string{"0.0.0.0/0"}}},
		"data.max_connections_per_address": {{"data.max_connections_per_address": 8, "data.trusted_proxies": []string{"10.0.0.1"}}},
		"gateway.metrics_listen_any":       {{"gateway.metrics_listen": "0.0.0.0:9450", "gateway.metrics_listen_any": true}},
		"gateway.health_listen_any":        {{"gateway.health_listen": "0.0.0.0:9451", "gateway.health_listen_any": true}},
		"gateway.audit_when_full": {{"gateway.audit_when_full": audit.FullEvict}, {"gateway.audit_when_full": audit.FullRefuse},
			{"gateway.audit_when_full": "a later mode"}},
		"gateway.audit_ignore_reads":      {{"gateway.audit_ignore_reads": []string{"/admin/policy"}}},
		"gateway.admin_profiling":         {{"gateway.admin_profiling": true}},
		"upstream.allow_public_addresses": {{"upstream.allow_public_addresses": true}},
		"upstream.unsigned_identity":      {{"upstream.unsigned_identity": true}},
	}
}

// neutral are the settings that weaken nothing on their own: places, sizes,
// timeouts, and choices inside the range the gateway allows.
func neutral() []string {
	return []string{
		"version",
		"gateway.database", "gateway.audit_log", "gateway.admin_listen", "gateway.metrics_listen", "gateway.health_listen",
		"gateway.admin_idle_timeout", "gateway.admin_session_lifetime", "gateway.admin_sessions", "gateway.audit_timeout",
		"gateway.audit_max_bytes", "gateway.audit_max_files", "gateway.audit_archive", "gateway.audit_archive_max_bytes",
		"gateway.audit_compress", "gateway.audit_min_free_percent", "gateway.audit_reserve_bytes",
		"gateway.audit_client_address", "gateway.audit_address_key", "gateway.history_keep", "gateway.shutdown_grace",
		"gateway.shutdown_delay", "gateway.jwt", "gateway.admin_ui",
		// Each record is still synced before its request is admitted.
		"gateway.audit_sync_window", "gateway.audit_prefill",
		"data.listen", "data.redirect_http", "data.max_body_bytes", "data.max_header_bytes", "data.max_connections",
		"data.max_in_flight", "data.http2", "data.ipv6_rate_prefix", "data.read_header_timeout", "data.read_timeout",
		"data.write_timeout", "data.idle_timeout",
		"upstream.dial_timeout", "upstream.response_header_timeout", "upstream.read_idle_timeout",
		"upstream.max_idle_per_upstream", "upstream.max_in_flight_per_upstream", "upstream.eject_after",
		"upstream.idle_conn_timeout", "upstream.tls_session_lifetime", "upstream.tls_profiles", "upstream.identity_key",
		"upstream.retiring_identity_key",
		"limits.policy_bytes", "limits.apis", "limits.operations", "limits.roles", "limits.permits", "limits.rate_counters",
		"limits.monitor_window",
	}
}

func TestEverySettingHasAStartDecision(t *testing.T) {
	t.Parallel()
	values, err := settingValues(nativeFile{})
	if err != nil {
		t.Fatal(err)
	}
	decided := slices.Concat(slices.Collect(maps.Keys(weakened())), neutral())
	slices.Sort(decided)
	if names := slices.Sorted(maps.Keys(values)); !slices.Equal(names, decided) {
		t.Fatalf("settings %v\ndecided %v", names, decided)
	}
}

func TestStartNamesEveryWeakening(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	report := func(values map[string]any) string {
		cfg, err := parseConfig(configDocument(t, dir, func(s map[string]any) {
			for setting, value := range values {
				section, name, _ := strings.Cut(setting, ".")
				gatewaytest.Section(s, section)[name] = value
			}
		}))
		if err != nil {
			t.Fatalf("%v: %v", values, err)
		}
		var logs gatewaytest.LogBuffer
		warnSettings(cfg, slog.New(slog.NewJSONHandler(&logs, nil)))
		return logs.String()
	}
	files := map[string]any{"certificate_file": filepath.Join(dir, "api.crt"), "key_file": filepath.Join(dir, "api.key")}
	for name, values := range map[string]map[string]any{
		"the defaults":               {"gateway.audit_archive": filepath.Join(dir, "archive")},
		"plain HTTP on loopback":     {"data.listen": "[::1]:9480"},
		"HTTPS on a network address": {"data.listen": "192.0.2.1:9480", "data.tls": map[string]any{"files": files}},
	} {
		if logs := report(values); logs != "" {
			t.Errorf("%s: reported as weak: %s", name, logs)
		}
	}
	for setting, cases := range weakened() {
		for _, values := range cases {
			if logs := report(values); !strings.Contains(logs, setting) {
				t.Errorf("%v: no warning names %s: %s", values, setting, logs)
			}
		}
	}
}
