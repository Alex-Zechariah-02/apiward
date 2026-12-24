// Both kinds of gateway stop alike: the health and metrics listeners answer
// until the requests in progress have ended, then close.

package gateway

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

func TestStopKeepsHealthUntilDrained(t *testing.T) {
	t.Parallel()
	for name, start := range map[string]func(e *gatewaytest.Env) (url string, c *controller.Controller, stop func() error){
		"standalone": func(e *gatewaytest.Env) (string, *controller.Controller, func() error) {
			gatewaytest.Seed(e.T, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
			cfg, err := loadNativeConfig(e.Config)
			if err != nil {
				e.T.Fatal(err)
			}
			g, err := startNative(cfg, slog.New(slog.DiscardHandler))
			if err != nil {
				e.T.Fatal(err)
			}
			return "http://" + e.DataAddr, g.controller, g.stop
		},
		"embedded": func(e *gatewaytest.Env) (string, *controller.Controller, func() error) {
			lib := openEmbedded(e)
			if err := lib.Start(); err != nil {
				e.T.Fatal(err)
			}
			host := httptest.NewServer(lib)
			e.T.Cleanup(host.Close)
			return host.URL, lib.deployment.controller, func() error { return lib.Stop(context.Background()) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := gatewaytest.NewEnv(t)
			settings := e.NativeSettings()
			health := gatewaytest.FreeAddr(t)
			gatewaytest.Section(settings, "gateway")["health_listen"] = health
			e.WriteNative(settings)
			held, free := make(chan struct{}), make(chan struct{})
			e.A.Handle = func(http.ResponseWriter, *http.Request) bool {
				close(held)
				<-free
				return false
			}
			url, c, stop := start(e)
			t.Cleanup(func() {
				if err := stop(); err != nil {
					t.Errorf("stop: %v", err)
				}
			})
			release := sync.OnceFunc(func() { close(free) })
			t.Cleanup(release)

			answered := make(chan error, 1)
			go func() {
				resp, err := (&http.Client{Timeout: requestTimeout}).Get(url + "/a/x")
				if err == nil {
					_, err = io.Copy(io.Discard, resp.Body)
					err = errors.Join(err, resp.Body.Close())
				}
				answered <- err
			}()
			select {
			case <-held:
			case err := <-answered:
				t.Fatalf("the request ended before it reached the upstream: %v", err)
			}
			stopped := make(chan error, 1)
			go func() { stopped <- stop() }()
			gatewaytest.WaitFor(t, time.Now().Add(5*time.Second), "the stop to begin", func() bool {
				return c.Admission() != controller.AdmissionReady
			})
			// Several rounds, so a listener that closes a moment after the stop begins is seen.
			for range 5 {
				for _, probe := range []struct {
					address, path string
					want          int
				}{
					{health, "/readyz", http.StatusServiceUnavailable},
					{e.Metrics, "/readyz", http.StatusServiceUnavailable},
					{e.Metrics, "/metrics", http.StatusOK},
				} {
					if got := status(t, probe.address, probe.path); got != probe.want {
						t.Fatalf("%s%s during the drain: %d, want %d", probe.address, probe.path, got, probe.want)
					}
				}
			}
			release()
			if err := <-answered; err != nil {
				t.Errorf("the request in progress: %v", err)
			}
			if err := <-stopped; err != nil {
				t.Fatalf("stop: %v", err)
			}
			if gatewaytest.Dialable(health) || gatewaytest.Dialable(e.Metrics) {
				t.Error("a listener stayed open after the stop")
			}
		})
	}
}
