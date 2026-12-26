// The connection bound of each listener beside the data listener: one
// connection more is closed at once and counted under the listener's name, and
// a connection that ends makes room for another.

package gateway

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
)

// headerWait is how long each listener keeps a connection that sends nothing.
const headerWait = 5 * time.Second

func TestListenersCapConnections(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	host, _, err := net.SplitHostPort(e.DataAddr)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(e.Dir, "data.crt"), filepath.Join(e.Dir, "data.key")
	writeCertificate(t, certFile, keyFile, host, 1)
	const redirects = 16
	health, plain := gatewaytest.FreeAddr(t), gatewaytest.FreeAddr(t)
	settings := e.NativeSettings()
	gatewaytest.Section(settings, "gateway")["health_listen"] = health
	data := gatewaytest.Section(settings, "data")
	data["max_connections"] = redirects
	data["tls"] = map[string]any{"files": map[string]any{"certificate_file": certFile, "key_file": keyFile}}
	data["redirect_http"] = map[string]any{"listen": plain, "origin": "https://api.example.com"}
	e.WriteNative(settings)
	cfg, err := loadNativeConfig(e.Config)
	if err != nil {
		t.Fatal(err)
	}
	g, err := startNative(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.stop() })
	refused := func(name string) int {
		t.Helper()
		w := httptest.NewRecorder()
		monitor.Metrics(g.controller.Observations(), func() []monitor.Gauge { return nil }).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		_, rest, found := strings.Cut(w.Body.String(), `gateway_listener_connections_refused_total{listener="`+name+`"} `)
		value, _, _ := strings.Cut(rest, "\n")
		n, err := strconv.Atoi(value)
		if !found || err != nil {
			t.Fatalf("no count of refused connections for %s", name)
		}
		return n
	}
	// 64 is the documented bound of the admin, metrics and health listeners.
	for _, c := range []struct {
		name, address string
		places        int
	}{{"admin", e.Admin, 64}, {"metrics", e.Metrics, 64}, {"health", health, 64}, {"redirect", plain, redirects}} {
		count := func() int { return refused(c.name) }
		held, before := overfill(t, c.name, c.address, c.places, count)
		gatewaytest.WaitFor(t, time.Now().Add(requestTimeout), "the count of the refused connection", func() bool { return count() > before })
		if got := count() - before; got != 1 {
			t.Errorf("%s: %d connections refused, want the one past %d", c.name, got, c.places)
		}
		if err := held[0].Close(); err != nil {
			t.Error(err)
		}
		client := &http.Client{Timeout: requestTimeout, Transport: &http.Transport{DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		gatewaytest.WaitFor(t, time.Now().Add(2*requestTimeout), "an answer of the "+c.name+" listener in the freed place", func() bool {
			reply, err := client.Get("http://" + c.address + "/livez")
			return err == nil && reply.Body.Close() == nil
		})
		for _, conn := range held[1:] {
			conn.Close()
		}
	}
}

// overfill opens places connections and one more, which must be closed at
// once, and returns the ones that are held and the count before them. A host
// so slow that the first ones reached headerWait meanwhile proves nothing, so
// that round is repeated once the listener has closed all of them.
func overfill(t *testing.T, name, address string, places int, count func() int) ([]net.Conn, int) {
	t.Helper()
	for range 10 {
		start, before := time.Now(), count()
		held := make([]net.Conn, places+1)
		for i := range held {
			conn, err := net.DialTimeout("tcp", address, requestTimeout)
			if err != nil {
				t.Fatalf("%s: connection %d: %v", name, i+1, err)
			}
			held[i] = conn
			t.Cleanup(func() { conn.Close() })
		}
		extra := held[places]
		if err := extra.SetReadDeadline(time.Now().Add(headerWait / 2)); err != nil {
			t.Fatal(err)
		}
		_, err := extra.Read(make([]byte, 1))
		if time.Since(start) < headerWait {
			if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("%s: connection %d was not closed: %v", name, places+1, err)
			}
			return held[:places], before
		}
		for i, conn := range held {
			if err := conn.SetReadDeadline(time.Now().Add(2 * headerWait)); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("%s: connection %d was not closed after %v without a request: %v", name, i+1, headerWait, err)
			}
			conn.Close()
		}
	}
	t.Fatalf("%s: the host opened no %d connections within %v", name, places+1, headerWait)
	return nil, 0
}
