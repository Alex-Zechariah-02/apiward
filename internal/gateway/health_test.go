// The health listener: it serves /livez and /readyz alone, so readiness can
// reach a load balancer without /metrics, and it stays on loopback unless
// gateway.health_listen_any is set.

package gateway

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

func TestHealthListener(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	settings := e.NativeSettings()
	healthAddr := gatewaytest.FreeAddr(t)
	gatewaytest.Section(settings, "gateway")["health_listen"] = healthAddr
	e.WriteNative(settings)
	cfg, err := loadNativeConfig(e.Config)
	if err != nil {
		t.Fatal(err)
	}
	g, err := startNative(cfg, slog.New(slog.NewJSONHandler(&gatewaytest.LogBuffer{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.stop() })
	for _, c := range []struct {
		address, path string
		want          int
	}{
		{healthAddr, "/livez", http.StatusOK},
		{healthAddr, "/readyz", http.StatusOK},
		{healthAddr, "/metrics", http.StatusNotFound},
		{cfg.metricsListen, "/readyz", http.StatusOK},
		{cfg.metricsListen, "/metrics", http.StatusOK},
	} {
		if got := status(t, c.address, c.path); got != c.want {
			t.Errorf("%s%s: %d, want %d", c.address, c.path, got, c.want)
		}
	}
	if checkHealth(e.Config, slog.New(slog.DiscardHandler)) != 0 {
		t.Error("the health command did not find the gateway ready through the health listener")
	}
}

// A health listener bound to a wildcard address serves /livez and /readyz
// alone, never /metrics, even though connections arrive on a concrete IP.
func TestHealthWildcardHidesMetrics(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	probe, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(probe.Addr().String())
	probe.Close()
	if err != nil {
		t.Fatal(err)
	}
	settings := e.NativeSettings()
	gatewaytest.Section(settings, "gateway")["health_listen"] = "0.0.0.0:" + port
	gatewaytest.Section(settings, "gateway")["health_listen_any"] = true
	e.WriteNative(settings)
	cfg, err := loadNativeConfig(e.Config)
	if err != nil {
		t.Fatal(err)
	}
	g, err := startNative(cfg, slog.New(slog.NewJSONHandler(&gatewaytest.LogBuffer{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.stop() })
	for _, c := range []struct {
		address, path string
		want          int
	}{
		{"127.0.0.1:" + port, "/livez", http.StatusOK},
		{"127.0.0.1:" + port, "/readyz", http.StatusOK},
		{"127.0.0.1:" + port, "/metrics", http.StatusNotFound},
		{cfg.metricsListen, "/readyz", http.StatusOK},
		{cfg.metricsListen, "/metrics", http.StatusOK},
	} {
		if got := status(t, c.address, c.path); got != c.want {
			t.Errorf("%s%s: %d, want %d", c.address, c.path, got, c.want)
		}
	}
}

func TestHealthListenLoopback(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	for name, c := range map[string]struct {
		any bool
		ok  bool
	}{"network health without switch": {false, false}, "network health with switch": {true, true}} {
		settings := e.NativeSettings()
		gatewaytest.Section(settings, "gateway")["health_listen"] = "0.0.0.0:9451"
		gatewaytest.Section(settings, "gateway")["health_listen_any"] = c.any
		e.WriteNative(settings)
		cfg, err := loadNativeConfig(e.Config)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err != nil && refused(err) != "gateway.health_listen" {
			t.Errorf("%s: %v does not name the setting", name, err)
		}
		if err == nil && !strings.Contains(fmtWeakenings(cfg), "gateway.health_listen_any") {
			t.Errorf("%s: no warning names gateway.health_listen_any", name)
		}
	}
}

func fmtWeakenings(cfg nativeConfig) string {
	var names []string
	for _, w := range weakenings(cfg) {
		names = append(names, w.setting)
	}
	return strings.Join(names, " ")
}

func status(t *testing.T, address, path string) int {
	t.Helper()
	// 5 s: a probe of a local listener; a hang must fail, not stall.
	client := &http.Client{Timeout: 5 * time.Second}
	reply, err := client.Get("http://" + address + path)
	if err != nil {
		t.Fatal(err)
	}
	// Read to its end, the body gives its connection back; else the next probe can dial a spare one, which a stop waits 5 s for.
	_, err = io.Copy(io.Discard, reply.Body)
	if err := errors.Join(err, reply.Body.Close()); err != nil {
		t.Fatal(err)
	}
	return reply.StatusCode
}
