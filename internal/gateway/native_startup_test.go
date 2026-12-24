// The native gateway's start and stop release every resource it holds.

package gateway

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// dataServer is the frame of the goroutine that serves the data listener.
const dataServer = "gateway.serveDeployment."

// The native gateway owned in this process releases everything it acquired:
// after a stop, and after a start that fails part way. Concurrent stops share
// one result.
func TestNativeStartAndStopRelease(t *testing.T) {
	// Serial: counts gateway goroutines across the whole test process.
	e := gatewaytest.NewEnv(t)
	provisional := e.Policy(e.A, true)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{Provisional: &provisional, Deadline: time.Now().Add(time.Hour)})
	e.WriteNative(e.NativeSettings())
	cfg, err := loadNativeConfig(e.Config)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewJSONHandler(&gatewaytest.LogBuffer{}, nil))
	writers, admins, servers := goroutines(auditWriter), goroutines(adminServer), goroutines(dataServer)

	g, err := startNative(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := e.Get("/b/x"); code != http.StatusOK || body != "B ok" {
		t.Fatalf("provisional generation: %d %q", code, body)
	}
	// A frame that names no running goroutine would make the release check pass always.
	if got := goroutines(dataServer); got <= servers {
		t.Fatalf("%d goroutines in %s while the gateway serves, want more than %d", got, dataServer, servers)
	}
	errs := make([]error, 3)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { errs[i] = g.stop() })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatalf("stop: %v", err)
		}
	}
	if err := <-g.served; !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("data-plane Serve returned %v", err)
	}
	assertNativeReleased(t, e, writers, admins, servers)

	for name, addr := range map[string]string{"data": e.DataAddr, "admin": e.Admin} {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		if g, err := startNative(cfg, logger); !refusedAddress(err, addr) {
			if g != nil {
				g.stop()
			}
			t.Fatalf("start with the %s address in use: %v", name, err)
		}
		l.Close()
		assertNativeReleased(t, e, writers, admins, servers)
	}
}

func refusedAddress(err error, addr string) bool {
	opErr, ok := errors.AsType[*net.OpError](err)
	return errors.Is(err, ErrListen) && ok && opErr.Addr != nil && opErr.Addr.String() == addr
}

// assertNativeReleased fails unless no native gateway of e's deployment holds
// anything: its goroutines ended, its listeners closed, its deployment lock
// and database free.
func assertNativeReleased(t *testing.T, e *gatewaytest.Env, writers, admins, servers int) {
	t.Helper()
	waitGoroutines(t, auditWriter, writers)
	waitGoroutines(t, adminServer, admins)
	waitGoroutines(t, dataServer, servers)
	if gatewaytest.Dialable(e.DataAddr) || gatewaytest.Dialable(e.Admin) || gatewaytest.Dialable(e.Metrics) {
		t.Fatal("a listener is still open")
	}
	gatewaytest.AssertDeploymentFree(t, e.Database)
}
