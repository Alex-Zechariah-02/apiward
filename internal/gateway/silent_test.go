// A stop with connections that never sent a request byte, on every listener.

package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// silentAge is the least age at which a stopping net/http server closes a
// connection without a request by itself.
const silentAge = 5 * time.Second

// Connections without one request byte (a client's spare connection, a TLS
// preconnect, a TCP health check) do not hold the stop: each listener closes
// them, while a request in progress is served.
func TestStopClosesSilentConnections(t *testing.T) {
	t.Parallel()
	for _, encrypted := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "TLS"}[encrypted], func(t *testing.T) {
			t.Parallel()
			for range 5 {
				if stopSilent(t, encrypted) {
					return
				}
			}
			t.Fatalf("no stop ended within %v of the first silent connection", silentAge)
		})
	}
}

// stopSilent stops a gateway that holds silent connections and one request in
// progress. A stop that ended when they had reached silentAge proves nothing:
// it reports false, and the round is repeated.
func stopSilent(t *testing.T, encrypted bool) bool {
	t.Helper()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	settings := e.NativeSettings()
	health := gatewaytest.FreeAddr(t)
	gatewaytest.Section(settings, "gateway")["health_listen"] = health
	addresses := map[string]string{"data": e.DataAddr, "health": health, "metrics": e.Metrics, "admin": e.Admin}
	data := "http://"
	held, free := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(free) })
	e.A.Handle = func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/a/held" {
			close(held)
			<-free
		}
		return false
	}
	host, _, err := net.SplitHostPort(e.DataAddr)
	if err != nil {
		t.Fatal(err)
	}
	trust := &tls.Config{RootCAs: x509.NewCertPool()}
	if encrypted {
		certFile, keyFile := filepath.Join(e.Dir, "data.crt"), filepath.Join(e.Dir, "data.key")
		trust.RootCAs.AddCert(writeCertificate(t, certFile, keyFile, host, 1))
		gatewaytest.Section(settings, "data")["tls"] = map[string]any{"files": map[string]any{"certificate_file": certFile, "key_file": keyFile}}
		// The redirect listener exists only beside a data listener with TLS.
		addresses["redirect"] = gatewaytest.FreeAddr(t)
		gatewaytest.Section(settings, "data")["redirect_http"] = map[string]any{"listen": addresses["redirect"], "origin": "https://gw.test"}
		data = "https://"
	}
	e.WriteNative(settings)
	cfg, err := loadNativeConfig(e.Config)
	if err != nil {
		t.Fatal(err)
	}
	g, err := startNative(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		release()
		g.stop()
	})

	dial := func(address string) net.Conn {
		t.Helper()
		conn, err := net.Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(3 * requestTimeout)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	// secure is a data connection ready for its first request byte.
	secure := func(protocol string) net.Conn {
		t.Helper()
		conn := dial(e.DataAddr)
		if !encrypted {
			return conn
		}
		config := trust.Clone()
		config.ServerName = host
		config.NextProtos = []string{protocol}
		client := tls.Client(conn, config)
		if err := client.Handshake(); err != nil {
			t.Fatal(err)
		}
		return client
	}
	first := time.Now()
	silent := map[string]net.Conn{}
	for name, address := range addresses {
		silent[name] = dial(address)
	}
	if encrypted {
		silent["data, ready for HTTP/1.1"], silent["data, ready for HTTP/2"] = secure("http/1.1"), secure("h2")
	}
	// Over HTTP/1.1 a stopping server answers no header that ends after the stop began.
	silent["data, half a header"] = secure("http/1.1")
	if _, err := io.WriteString(silent["data, half a header"], "GET /a/x HTTP/1.1\r\n"); err != nil {
		t.Fatal(err)
	}
	begun := secure("http/1.1")
	if _, err := io.WriteString(begun, "GET /a/held HTTP/1.1\r\nHost: gw\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-held:
	case <-time.After(requestTimeout):
		t.Fatal("the held request was not forwarded")
	}
	// A listener accepts in order: once it answers a later connection,
	// it holds the silent one.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: trust, DisableKeepAlives: true}, Timeout: requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for name, address := range addresses {
		scheme := "http://"
		if name == "data" {
			scheme = data
		}
		resp, err := client.Get(scheme + address)
		if err != nil {
			t.Fatal(err)
		}
		if err := resp.Body.Close(); err != nil {
			t.Fatal(err)
		}
	}

	stopped := make(chan error, 1)
	go func() { stopped <- g.stop() }()
	if _, err := silent["data"].Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the silent data connection was not closed: %v", err)
	}
	release()
	resp, err := http.ReadResponse(bufio.NewReader(begun), nil)
	if err != nil {
		t.Fatalf("the request in progress: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Errorf("the request in progress: %d", resp.StatusCode)
	}
	// Every listener shares the grace, so one that waits for a silent
	// connection ends it. The audit log has a wait of its own.
	err = <-stopped
	if time.Since(first) >= silentAge {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("stop: %v", err)
	}
	for name, conn := range silent {
		if _, err := io.Copy(io.Discard, conn); errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%s: still open after the stop: %v", name, err)
		}
	}
	return true
}
