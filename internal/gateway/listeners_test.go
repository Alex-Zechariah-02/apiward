// The data listener's TLS from files, the redirect listener, listening on
// every interface and the health endpoints. Certificates are generated here.

package gateway

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// writeCertificate writes a self-signed certificate for host and its PKCS #8
// key, mode 0600, and returns the certificate.
func writeCertificate(t *testing.T, certFile, keyFile, host string, serial int64) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: host},
		IPAddresses: []net.IP{net.ParseIP(host)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600) != nil ||
		os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600) != nil {
		t.Fatal("writing the certificate files")
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

// The data listener serves TLS from files and HTTP/2 by ALPN: the upstream
// learns the request came over https in HTTP/2, a failed reload keeps the served certificate and is
// recorded, a good one replaces it, and readiness reflects the gateway.
func TestDataListenerTLSFiles(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	host, _, _ := net.SplitHostPort(e.DataAddr)
	certFile, keyFile := filepath.Join(e.Dir, "data.crt"), filepath.Join(e.Dir, "data.key")
	first := writeCertificate(t, certFile, keyFile, host, 1)
	settings := e.NativeSettings()
	gatewaytest.Section(settings, "data")["tls"] = map[string]any{"files": map[string]any{"certificate_file": certFile, "key_file": keyFile}}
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
	served := func() *x509.Certificate {
		t.Helper()
		roots := x509.NewCertPool()
		roots.AddCert(first)
		roots.AddCert(g.certificate.current.Load().Leaf)
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, ForceAttemptHTTP2: true}, Timeout: requestTimeout}
		reply, err := client.Get("https://" + e.DataAddr + "/a/x")
		if err != nil {
			t.Fatal(err)
		}
		defer reply.Body.Close()
		if reply.StatusCode != http.StatusOK || reply.TLS.NegotiatedProtocol != "h2" || reply.ProtoMajor != 2 {
			t.Fatalf("%d over %q", reply.StatusCode, reply.TLS.NegotiatedProtocol)
		}
		return reply.TLS.PeerCertificates[0]
	}
	if served().SerialNumber.Int64() != 1 {
		t.Fatal("not the configured certificate")
	}
	if receipts := e.A.Receipts(); len(receipts) != 1 || receipts[0].Headers.Get("X-Forwarded-Proto") != "https" || receipts[0].Headers.Get("Via") != "2 gateway" {
		t.Fatalf("upstream receipts %+v", receipts)
	}
	if err := os.WriteFile(keyFile, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	g.certificate.reload()
	if served().SerialNumber.Int64() != 1 {
		t.Fatal("a failed reload replaced the certificate")
	}
	writeCertificate(t, certFile, keyFile, host, 2)
	g.certificate.reload()
	if served().SerialNumber.Int64() != 2 {
		t.Fatal("a good reload kept the old certificate")
	}
	reply, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + cfg.metricsListen + "/readyz")
	if err != nil || reply.StatusCode != http.StatusOK {
		t.Fatalf("readyz: %v %v", reply, err)
	}
	reply.Body.Close()
	if err := g.stop(); err != nil {
		t.Fatal(err)
	}
	log, err := os.ReadFile(e.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range []string{`"tls.reload_failed"`, `"tls.reloaded"`, `"gateway.started"`, `"kind":"gateway.key","target":"test-a"`} {
		if !strings.Contains(string(log), record) {
			t.Errorf("no %s record", record)
		}
	}
}

// The redirect answers 308 to the configured origin whatever the client
// names as host, keeps the path and query, and counts its redirects only.
func TestRedirectListener(t *testing.T) {
	t.Parallel()
	observed := monitor.New(policy.DefaultWindow, policy.DefaultAPIs)
	h := redirect("https://api.example.com", observed)
	for target, want := range map[string]string{
		"/orders?id=7":          "https://api.example.com/orders?id=7",
		"http://evil.example/x": "https://api.example.com/x",
		"//evil.example/x":      "https://api.example.com//evil.example/x",
	} {
		r := httptest.NewRequest(http.MethodPost, target, strings.NewReader("body"))
		r.Host = "evil.example"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusPermanentRedirect || w.Header().Get("Location") != want || w.Header().Get("Content-Length") != "0" || w.Header().Get("Connection") != "close" {
			t.Errorf("%s: %d %v", target, w.Code, w.Header())
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodOptions, "*", nil))
	if w.Code != http.StatusBadRequest {
		t.Errorf("OPTIONS *: %d", w.Code)
	}
	metrics := httptest.NewRecorder()
	monitor.Metrics(observed, func() []monitor.Gauge { return nil }).ServeHTTP(metrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(metrics.Body.String(), "gateway_redirects_total 3\n") {
		t.Fatalf("metrics:\n%s", metrics.Body.String())
	}
}

// Health answers carry fixed bodies; other paths still reach the metrics.
func TestHealthEndpoints(t *testing.T) {
	t.Parallel()
	for _, ok := range []bool{true, false} {
		h := health(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if _, err := io.WriteString(w, "metrics"); err != nil {
				t.Errorf("writing the metrics response: %v", err)
			}
		}), func() bool { return ok })
		for path, want := range map[string]string{"/livez": "ok\n", "/readyz": map[bool]string{true: "ok\n", false: "unavailable\n"}[ok], "/metrics": "metrics"} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			status := http.StatusOK
			if path == "/readyz" && !ok {
				status = http.StatusServiceUnavailable
			}
			if w.Code != status || w.Body.String() != want {
				t.Errorf("ready %v %s: %d %q", ok, path, w.Code, w.Body.String())
			}
		}
	}
	for from, want := range map[string]string{"0.0.0.0:9450": "127.0.0.1:9450", "[::]:9450": "[::1]:9450"} {
		if got := loopbackForm(from); got != want {
			t.Errorf("loopback form %s", got)
		}
	}
}

// Every interface and the network-wide metrics listener are deliberate
// switches; ACME is not available.
func TestListenAllInterfaces(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	set := func(section, name string, value any) func(map[string]any) {
		return func(s map[string]any) { gatewaytest.Section(s, section)[name] = value }
	}
	both := func(changes ...func(map[string]any)) func(map[string]any) {
		return func(s map[string]any) {
			for _, change := range changes {
				change(s)
			}
		}
	}
	tlsFiles := set("data", "tls", map[string]any{"files": map[string]any{"certificate_file": filepath.Join(dir, "c.pem"), "key_file": filepath.Join(dir, "k.pem")}})
	for name, tc := range map[string]struct {
		change func(map[string]any)
		ok     bool
	}{
		"all interfaces without the switch": {set("data", "listen", "0.0.0.0:9480"), false},
		"all interfaces with the switch":    {both(set("data", "listen", "0.0.0.0:9480"), set("data", "listen_all_interfaces", true)), true},
		"network metrics without switch":    {set("gateway", "metrics_listen", "0.0.0.0:9450"), false},
		"network metrics with switch":       {both(set("gateway", "metrics_listen", "0.0.0.0:9450"), set("gateway", "metrics_listen_any", true)), true},
		"redirect without TLS":              {set("data", "redirect_http", map[string]any{"listen": "127.0.0.2:9080", "origin": "https://api.example.com"}), false},
		"redirect origin with a path":       {both(tlsFiles, set("data", "redirect_http", map[string]any{"listen": "127.0.0.2:9080", "origin": "https://api.example.com/x"})), false},
		"redirect with TLS":                 {both(tlsFiles, set("data", "redirect_http", map[string]any{"listen": "127.0.0.2:9080", "origin": "https://api.example.com"})), true},
		"ACME":                              {set("data", "tls", map[string]any{"acme": map[string]any{"domains": []string{"api.example.com"}}}), false},
		"every peer a proxy":                {set("data", "trusted_proxies", []any{"10.0.0.0/8", "::/0"}), true},
	} {
		cfg, err := parseConfig(configDocument(t, dir, tc.change))
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
		// A switch that is on is named in a start warning.
		var logs gatewaytest.LogBuffer
		warnSettings(cfg, slog.New(slog.NewJSONHandler(&logs, nil)))
		for setting, on := range map[string]bool{"data.listen_all_interfaces": cfg.listen == "0.0.0.0:9480", "gateway.metrics_listen_any": cfg.metricsListen == "0.0.0.0:9450",
			"data.trusted_proxies": name == "every peer a proxy"} {
			if on != strings.Contains(logs.String(), setting) {
				t.Errorf("%s: warning for %s %v, want %v", name, setting, !on, on)
			}
		}
	}
}

// The health command reads the configuration file alone: an unreadable
// identity key and a missing TLS profile file do not stop it asking. The
// jwks command refuses when signing is turned off.
func TestHealthCommand(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	broken := filepath.Join(dir, "identity.pem")
	if err := os.WriteFile(broken, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	document := configDocument(t, dir, func(s map[string]any) {
		gatewaytest.Section(s, "gateway")["metrics_listen"] = "127.0.0.1:1"
		gatewaytest.Section(s, "upstream")["identity_key"] = broken
		gatewaytest.Section(s, "upstream")["tls_profiles"] = []any{map[string]any{"id": "fetch", "ca_file": filepath.Join(dir, "none.pem")}}
	})
	if err := os.WriteFile(path, document, 0o600); err != nil {
		t.Fatal(err)
	}
	var logs gatewaytest.LogBuffer
	if code := checkHealth(path, slog.New(slog.NewJSONHandler(&logs, nil))); code != exitFailed || !strings.Contains(logs.String(), `"msg":"not ready"`) {
		t.Fatalf("exit %d: %s", code, logs.String())
	}
	// The jwks command reads the same file; with signing turned off it has
	// no key set to print and refuses rather than print nothing.
	unsigned := configDocument(t, dir, func(s map[string]any) { gatewaytest.Section(s, "upstream")["unsigned_identity"] = true })
	if err := os.WriteFile(path, unsigned, 0o600); err != nil {
		t.Fatal(err)
	}
	var refused gatewaytest.LogBuffer
	if code := printJWKS(path, slog.New(slog.NewJSONHandler(&refused, nil))); code != exitFailed || !strings.Contains(refused.String(), "unsigned_identity is set") {
		t.Fatalf("jwks with signing off: exit %d: %s", code, refused.String())
	}
}

// The health command asks the configured listener itself: a redirect is
// its answer, not a place to follow to a ready-looking page.
func TestHealthCommandKeepsRedirect(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	document := configDocument(t, dir, func(s map[string]any) {
		gatewaytest.Section(s, "gateway")["metrics_listen"] = server.Listener.Addr().String()
	})
	if err := os.WriteFile(path, document, 0o600); err != nil {
		t.Fatal(err)
	}
	var logs gatewaytest.LogBuffer
	if code := checkHealth(path, slog.New(slog.NewJSONHandler(&logs, nil))); code != exitFailed || !strings.Contains(logs.String(), `"status":302`) {
		t.Fatalf("exit %d: %s", code, logs.String())
	}
}
