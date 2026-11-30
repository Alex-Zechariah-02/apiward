// The metrics listener end to end.

package integration

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

func TestFetchMetrics(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	e.Get("/a/customer-order-identifier", gatewaytest.Bearer(t, "alice")...)
	e.Get("/a/no-token")
	e.Get("/unknown-item-identifier")
	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	if code, body, _ := e.As(admin, "PUT", "/admin/blocked-accounts/secret-subject", `{"reason":"test"}`, "Idempotency-Key", "metrics-block-test"); code != http.StatusOK {
		t.Fatalf("block: %d %s", code, body)
	}
	// A wedged listener fails the test instead of hanging the suite.
	client := &http.Client{Timeout: 10 * time.Second}
	response, err := client.Get("http://" + e.Metrics + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := string(data)
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("metrics: %d %v", response.StatusCode, response.Header)
	}
	lines := strings.Split(body, "\n")
	for _, text := range []string{`gateway_requests_total{api="a",operation="read-a",decision="allowed"} 1`, `gateway_request_duration_seconds_count{api="a"} 2`, `apiward_gateway_overhead_seconds_count{api="a"} 1`, `apiward_upstream_seconds_count{api="a"} 1`, "gateway_policy_revision 1", "gateway_temporary_rules_active 0", "gateway_blocked_accounts 1", "gateway_event_stream_dropped_total 0"} {
		if !slices.Contains(lines, text) {
			t.Errorf("missing %s in %s", text, body)
		}
	}
	for i, secret := range []string{"alice", "secret-subject", "customer-order-identifier", "unknown-item-identifier", "127.0.0.1"} {
		if strings.Contains(body, secret) {
			t.Errorf("metrics leak private value %d", i)
		}
	}
	for _, path := range []string{"/admin/status", "/", "/metrics/"} {
		response, err := client.Get("http://" + e.Metrics + path)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Errorf("metrics %s: %d", path, response.StatusCode)
		}
	}
	if code, _ := e.Get("/metrics"); code != http.StatusNotFound {
		t.Errorf("metrics exposed on data: %d", code)
	}
}
