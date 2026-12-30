// A listener beside the data plane that fails takes nothing else with it.

package gateway

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/admin"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

func TestListenerFailureLeavesTheDataPlane(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	settings := e.NativeSettings()
	gatewaytest.Section(settings, "gateway")["health_listen"] = gatewaytest.FreeAddr(t)
	e.WriteNative(settings)
	cfg, err := loadNativeConfig(e.Config)
	if err != nil {
		t.Fatal(err)
	}
	logs := &gatewaytest.LogBuffer{}
	d, err := openDeployment(cfg, slog.New(slog.NewJSONHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	metrics, health, err := d.listen(admin.ServesPlain)
	if err != nil {
		t.Fatal(err)
	}
	d.serve(metrics, health)
	t.Cleanup(func() {
		if err := errors.Join(d.finish(context.Background())); err != nil {
			t.Error(err)
		}
	})
	client := &http.Client{Timeout: requestTimeout}
	scrape := func() string {
		t.Helper()
		reply, err := client.Get("http://" + cfg.metricsListen + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		defer reply.Body.Close()
		text, err := io.ReadAll(reply.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}
	// The listeners answer before the security log is open.
	gatewaytest.WaitFor(t, time.Now().Add(requestTimeout), "a ready gateway", func() bool { return status(t, cfg.healthListen, "/readyz") == http.StatusOK })
	if !strings.Contains(scrape(), "gateway_listener_failures_total 0\n") {
		t.Fatal("a listener is counted as failed before the failure")
	}
	// The socket ends without a stop of the gateway, as when the system takes it.
	if err := health.Close(); err != nil {
		t.Fatal(err)
	}
	const message = "listener stopped; the data plane keeps serving"
	gatewaytest.WaitFor(t, time.Now().Add(requestTimeout), "the report of the stopped listener", func() bool { return logs.Logged(message) != nil })
	if line := logs.Logged(message); line["listener"] != "health" || line["level"] != "ERROR" {
		t.Errorf("the stopped listener is logged as %v", line)
	}
	if gatewaytest.Dialable(cfg.healthListen) {
		t.Error("the stopped listener still takes connections")
	}
	if !strings.Contains(scrape(), "gateway_listener_failures_total 1\n") {
		t.Error("the failure is not counted once")
	}
	w := httptest.NewRecorder()
	d.enforcement.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/a/x", nil))
	if w.Code != http.StatusOK || e.A.Count() != 1 {
		t.Errorf("a request after the failure: %d %s, %d at the upstream", w.Code, w.Body, e.A.Count())
	}
}
