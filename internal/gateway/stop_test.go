// Graceful shutdown ordering of the native gateway's listeners and policy.

package gateway

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// closeProbe registers as a second listener on the data http.Server so Close
// runs inside http.Server.Shutdown before any OnShutdown callback fires.
type closeProbe struct {
	ready     chan struct{}
	closed    chan struct{}
	readyOnce sync.Once
	closeOnce sync.Once
	onClose   func()
}

func newCloseProbe(onClose func()) *closeProbe {
	return &closeProbe{ready: make(chan struct{}), closed: make(chan struct{}), onClose: onClose}
}

func (p *closeProbe) Accept() (net.Conn, error) {
	p.readyOnce.Do(func() { close(p.ready) })
	<-p.closed
	return nil, net.ErrClosed
}

func (p *closeProbe) Close() error {
	p.closeOnce.Do(func() {
		p.onClose()
		close(p.closed)
	})
	return nil
}

func (p *closeProbe) Addr() net.Addr { return &net.TCPAddr{} }

// Shutdown closes the data listener before withdrawing the published policy,
// so requests never meet an open data socket answering 503 while an auxiliary
// listener is still draining.
func TestShutdownClosesDataBeforePolicy(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	e.WriteNative(e.NativeSettings())
	cfg, err := loadNativeConfig(e.Config)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewJSONHandler(&gatewaytest.LogBuffer{}, nil))
	d, err := openDeployment(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	inMetrics, releaseMetrics := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(releaseMetrics) })
	t.Cleanup(release)
	baseMetrics := d.metrics.Handler
	d.metrics.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			close(inMetrics)
			<-releaseMetrics
		}
		baseMetrics.ServeHTTP(w, r)
	})
	g, err := serveDeployment(d, logger)
	if err != nil {
		t.Fatal(err)
	}
	var policyPresentAtClose atomic.Bool
	probe := newCloseProbe(func() {
		policyPresentAtClose.Store(d.controller.Current() != nil)
	})
	probeDone := make(chan error, 1)
	go func() { probeDone <- g.data.Serve(probe) }()
	checkProbe := sync.OnceFunc(func() {
		t.Helper()
		select {
		case err := <-probeDone:
			if !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("probe serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("probe serve did not return")
		}
	})
	t.Cleanup(func() {
		release()
		g.stop()
		checkProbe()
	})
	select {
	case <-probe.ready:
	case <-time.After(5 * time.Second):
		t.Fatal("probe listener was not tracked by the data server")
	}

	metricsDone := make(chan error, 1)
	go func() {
		client := &http.Client{Timeout: requestTimeout}
		resp, err := client.Get("http://" + e.Metrics + "/metrics")
		if err == nil {
			resp.Body.Close()
		}
		metricsDone <- err
	}()
	select {
	case <-inMetrics:
	case <-time.After(5 * time.Second):
		t.Fatal("metrics request did not reach the handler")
	}

	stopped := make(chan error, 1)
	go func() { stopped <- g.stop() }()
	gatewaytest.WaitFor(t, time.Now().Add(5*time.Second), "shutdown starts draining", g.draining.Load)

	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: time.Second}
	closed := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://" + e.DataAddr + "/a/x")
		if err != nil {
			// A dial failure means the listener closed; a timeout means it stayed open.
			var opErr *net.OpError
			refused := errors.Is(err, syscall.ECONNREFUSED) || (errors.As(err, &opErr) && opErr.Op == "dial")
			if !refused {
				t.Fatalf("data listener did not refuse the connection: %v", err)
			}
			closed = true
			break
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("reading data listener response: %v", err)
		}
		if resp.StatusCode == http.StatusServiceUnavailable {
			t.Fatalf("data listener answered 503 while still open during shutdown: %s", body)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !closed {
		t.Fatal("data listener stayed open while metrics drained")
	}
	release()
	if err := <-metricsDone; err != nil {
		t.Fatalf("metrics request: %v", err)
	}
	if err := <-stopped; err != nil {
		t.Fatalf("stop: %v", err)
	}
	checkProbe()
	if !policyPresentAtClose.Load() {
		t.Fatal("published policy was withdrawn before the data listener closed")
	}
}
