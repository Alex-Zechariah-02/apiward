// Configuration settings and refusals.

package gateway

import (
	"encoding/json"
	"maps"
	"net/netip"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/forward"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// configDocument is a complete native configuration whose paths point into
// dir; a test changes it with change before encoding it.
func configDocument(t *testing.T, dir string, change func(settings map[string]any)) []byte {
	t.Helper()
	settings := map[string]any{
		"version": 1,
		"gateway": map[string]any{
			"database":     filepath.Join(dir, "state.db"),
			"audit_log":    filepath.Join(dir, "audit.log"),
			"admin_listen": "127.0.0.1:9440",
			"jwt":          map[string]any{"issuer": "issuer", "audience": "gateway", "keys": []pipeline.VerificationKey{{Kid: "test-a", PublicKeyFile: filepath.Join(dir, "issuer.pem")}}},
		},
		"data": map[string]any{"listen": "127.0.0.2:9480"},
	}
	if change != nil {
		change(settings)
	}
	document, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	return document
}

func parseConfig(document []byte) (nativeConfig, error) {
	settings, err := decodeNativeFile(document)
	if err != nil {
		return nativeConfig{}, err
	}
	cfg, err := settings.check()
	if err != nil {
		return nativeConfig{}, err
	}
	return cfg.loadFiles()
}

// A minimal file takes the legacy values for every bound it omits, and every
// written setting is taken as written.
func TestNativeConfigSettings(t *testing.T) {
	// Serial: sets APIWARD_TEST_DASHBOARD for the whole process.
	dir := t.TempDir()
	document := configDocument(t, dir, nil)
	cfg, err := parseConfig(document)
	if err != nil {
		t.Fatal(err)
	}
	written, err := decodeNativeFile(document)
	if err != nil {
		t.Fatal(err)
	}
	// Without upstream settings: no public addresses and no TLS profiles.
	closed, err := forward.LoadNetwork(false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	want := nativeConfig{
		controller: controller.Config{
			Database:             filepath.Join(dir, "state.db"),
			AuditLog:             filepath.Join(dir, "audit.log"),
			AdminListen:          "127.0.0.1:9440",
			AdminIdleTimeout:     15 * time.Minute,
			AdminSessionLifetime: 8 * time.Hour,
			AdminSessions:        8,
			AuditTimeout:         2 * time.Second,
			AuditMaxBytes:        64 << 20,
			AuditMaxFiles:        8,
			HistoryKeep:          1000,
			AuditQueue:           4096, // four places per in-flight request (audit.QueueSize)
			JWT:                  gatewaytest.TestTrust("issuer", "gateway", filepath.Join(dir, "issuer.pem")),
			Network:              closed,
			Limits:               policy.Limits{PolicyBytes: 64 << 10, APIs: 64, Operations: 256, Roles: 64, Permits: 4096, RateCounters: 32768, Window: 10000},
			AuditPrivacy:         audit.Privacy{Mode: audit.AddressFull},
			AuditOutcomeWindow:   52 * time.Second, // read_header_timeout + write_timeout + forward.UpstreamTimeouts.Longest
			AuditStorage:         audit.Storage{Archive: filepath.Join(dir, "archive"), ArchiveBytes: 10 << 30, MinFree: 10, Reserve: 64 << 20},
		},
		listen:            "127.0.0.2:9480",
		metricsListen:     "127.0.0.1:9450",
		identityKey:       filepath.Join(dir, "identity.pem"),
		limits:            pipeline.Limits{MaxBodyBytes: 16 << 10, MaxInFlight: 1024, MaxPerUpstream: 768, IPv6RatePrefix: 64, ModuleTimeout: 30 * time.Second},
		maxConnections:    1024,
		http2:             true,
		headerLimit:       16 << 10,
		readHeaderTimeout: 5 * time.Second,
		readTimeout:       10 * time.Second,
		writeTimeout:      30 * time.Second,
		idleTimeout:       5 * time.Minute,
		shutdownGrace:     5 * time.Second,
		upstream:          forward.UpstreamTimeouts{Dial: 2 * time.Second, ResponseHeader: 5 * time.Second, ReadIdle: 5 * time.Second},
		pool:              forward.PoolSettings{MaxIdle: 1024, IdleTimeout: 30 * time.Second, EjectAfter: 5},
		file:              written,
		sessionLife:       time.Hour,
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("defaults\n got %+v\nwant %+v", cfg, want)
	}

	site := writeDashboard(t)
	// ${NAME} takes an environment variable; $${ writes a literal ${.
	t.Setenv("APIWARD_TEST_DASHBOARD", site)
	cfg, err = parseConfig(configDocument(t, dir, func(s map[string]any) {
		raw := s["gateway"]
		section, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("gateway is %T, want map[string]any", raw)
		}
		section["database"] = filepath.Join(dir, "$${state}.db")
		maps.Copy(section, map[string]any{
			"admin_idle_timeout": "10m", "admin_session_lifetime": "1h", "admin_sessions": 3, "audit_timeout": "1s",
			"audit_max_bytes": 1 << 20, "audit_max_files": 4, "admin_ui": "${APIWARD_TEST_DASHBOARD}",
			"audit_when_full": "evict_oldest", "shutdown_grace": "30s", "shutdown_delay": "2s", "audit_sync_window": "2ms",
			"audit_prefill": false,
		})
		rawData := s["data"]
		data, ok := rawData.(map[string]any)
		if !ok {
			t.Fatalf("data is %T, want map[string]any", rawData)
		}
		maps.Copy(data, map[string]any{
			"max_body_bytes": 2048, "max_header_bytes": 32768, "read_header_timeout": "2s", "read_timeout": "3s",
			"write_timeout": "4s", "idle_timeout": "1m", "max_in_flight": 512, "ipv6_rate_prefix": 56, "trusted_proxies": []string{"10.0.0.0/8", "192.0.2.7"}, "max_connections": 100, "http2": false,
		})
		s["upstream"] = map[string]any{"dial_timeout": "1s", "response_header_timeout": "3s", "read_idle_timeout": "2m",
			"max_idle_per_upstream": 0, "idle_conn_timeout": "5s", "tls_session_lifetime": "10m", "eject_after": 0}
		s["limits"] = map[string]any{"policy_bytes": 32 << 10, "apis": 256, "operations": 400, "roles": 1, "permits": 1170,
			"rate_counters": 1 << 20, "monitor_window": 100000}
	}))
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.controller
	if c.AdminIdleTimeout != 10*time.Minute || c.AdminSessionLifetime != time.Hour || c.AdminSessions != 3 || c.AuditTimeout != time.Second ||
		c.AuditMaxBytes != 1<<20 || c.AuditMaxFiles != 4 || cfg.adminUI != site || c.Database != filepath.Join(dir, "${state}.db") ||
		c.AuditWhenFull != "evict_oldest" || c.AuditQueue != 2048 || c.AuditSyncWindow != 2*time.Millisecond || !c.AuditAppend || cfg.shutdownGrace != 30*time.Second || cfg.shutdownDelay != 2*time.Second ||
		!reflect.DeepEqual(cfg.limits, pipeline.Limits{MaxBodyBytes: 2048, MaxInFlight: 512, MaxPerUpstream: 384, IPv6RatePrefix: 56, ModuleTimeout: 4 * time.Second, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.0.2.7/32")}}) || cfg.maxConnections != 100 || cfg.http2 || cfg.headerLimit != 32768 || cfg.readHeaderTimeout != 2*time.Second ||
		cfg.readTimeout != 3*time.Second || cfg.writeTimeout != 4*time.Second || cfg.idleTimeout != time.Minute ||
		cfg.upstream != (forward.UpstreamTimeouts{Dial: time.Second, ResponseHeader: 3 * time.Second, ReadIdle: 2 * time.Minute}) ||
		cfg.pool != (forward.PoolSettings{MaxIdle: 0, IdleTimeout: 5 * time.Second}) ||
		c.Limits != (policy.Limits{PolicyBytes: 32 << 10, APIs: 256, Operations: 400, Roles: 1, Permits: 1170, RateCounters: 1 << 20, Window: 100000}) {
		t.Fatalf("written settings not taken: %+v", cfg)
	}
}
