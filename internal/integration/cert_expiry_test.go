// Certificate expiry metric and alert A5 tests.

package integration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"maps"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

func writeTestCert(t *testing.T, dir, prefix string, validFor time.Duration) (string, string, time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	notAfter := now.Add(validFor)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: prefix},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, prefix+".crt.pem")
	keyPath := filepath.Join(dir, prefix+".key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, notAfter
}

func labeledMetric(t *testing.T, text, name string, labels map[string]string) (float64, bool) {
	t.Helper()
	for line := range strings.SplitSeq(text, "\n") {
		got, set, raw, ok := parseSample(line)
		if !ok || got != name || !maps.Equal(set, labels) {
			continue
		}
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			t.Fatalf("parsing %q: %v", line, err)
		}
		return v, true
	}
	return 0, false
}

func parseSample(line string) (name string, labels map[string]string, value string, ok bool) {
	if line == "" || line[0] == '#' {
		return "", nil, "", false
	}
	head, rest, braced := strings.Cut(line, "{")
	if !braced {
		name, value, found := strings.Cut(line, " ")
		if !found || name == "" {
			return "", nil, "", false
		}
		return name, nil, strings.TrimSpace(value), true
	}
	if head == "" {
		return "", nil, "", false
	}
	end := outsideQuotes(rest, '}')
	if end < 0 || end+1 >= len(rest) || rest[end+1] != ' ' {
		return "", nil, "", false
	}
	set, parsed := parseLabels(rest[:end])
	if !parsed {
		return "", nil, "", false
	}
	return head, set, strings.TrimSpace(rest[end+1:]), true
}

func parseLabels(s string) (map[string]string, bool) {
	labels := map[string]string{}
	for s != "" {
		var pair string
		if i := outsideQuotes(s, ','); i < 0 {
			pair, s = s, ""
		} else {
			pair, s = s[:i], s[i+1:]
		}
		key, quoted, found := strings.Cut(pair, "=")
		if !found || key == "" {
			return nil, false
		}
		value, err := strconv.Unquote(quoted)
		if err != nil {
			return nil, false
		}
		if value != "" {
			labels[key] = value
		}
	}
	return labels, true
}

// outsideQuotes finds the first target byte outside a quoted label value,
// where a backslash escapes the next byte.
func outsideQuotes(s string, target byte) int {
	quote := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			quote = !quote
		default:
			if s[i] == target && !quote {
				return i
			}
		}
	}
	return -1
}

func TestCertificateExpiryMetric(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})

	dataCert, dataKey, dataExp := writeTestCert(t, e.Dir, "data", 30*24*time.Hour)
	upCert, upKey, upExp := writeTestCert(t, e.Dir, "upstream", 20*24*time.Hour)

	settings := e.NativeSettings()
	gatewaytest.Section(settings, "data")["tls"] = map[string]any{
		"files": map[string]any{"certificate_file": dataCert, "key_file": dataKey},
	}
	gatewaytest.Section(settings, "upstream")["tls_profiles"] = []any{
		map[string]any{"id": "partner", "client_certificate_file": upCert, "client_key_file": upKey},
	}
	e.WriteNative(settings)
	e.Start(gatewaytest.Binaries.Plain)

	metrics := scrapeMetrics(t, e.Metrics)
	wantData := float64(dataExp.Unix())
	wantUp := float64(upExp.Unix())
	if got, ok := labeledMetric(t, metrics, "gateway_tls_certificate_not_after_seconds", map[string]string{"role": "data"}); !ok || got != wantData {
		t.Fatalf("data cert gauge = (%v, %v), want (%v, true)\n%s", got, ok, wantData, metrics)
	}
	if got, ok := labeledMetric(t, metrics, "gateway_tls_certificate_not_after_seconds", map[string]string{"role": "upstream", "profile": "partner"}); !ok || got != wantUp {
		t.Fatalf("upstream cert gauge = (%v, %v), want (%v, true)\n%s", got, ok, wantUp, metrics)
	}
}

func TestAlertA5CertificateExpiry(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})

	dataCert, dataKey, _ := writeTestCert(t, e.Dir, "data-med", 10*24*time.Hour)
	upCert, upKey, _ := writeTestCert(t, e.Dir, "up-crit", 2*24*time.Hour)
	okCert, okKey, _ := writeTestCert(t, e.Dir, "up-ok", 60*24*time.Hour)

	settings := e.NativeSettings()
	gatewaytest.Section(settings, "data")["tls"] = map[string]any{
		"files": map[string]any{"certificate_file": dataCert, "key_file": dataKey},
	}
	gatewaytest.Section(settings, "upstream")["tls_profiles"] = []any{
		map[string]any{"id": "expiring", "client_certificate_file": upCert, "client_key_file": upKey},
		map[string]any{"id": "healthy", "client_certificate_file": okCert, "client_key_file": okKey},
	}
	e.WriteNative(settings)
	e.Start(gatewaytest.Binaries.Plain)

	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	code, body, _ := e.As(admin, http.MethodGet, "/admin/alerts", "")
	if code != http.StatusOK {
		t.Fatalf("GET /admin/alerts: %d %s", code, body)
	}
	resp := fromJSON[struct {
		Rules  string `json:"rules"`
		Alerts []struct {
			ID       string `json:"id"`
			Severity string `json:"severity"`
			Object   string `json:"object"`
			Message  string `json:"message"`
		} `json:"alerts"`
	}](t, body)
	if resp.Rules != "checks-0.8" {
		t.Fatalf("rules = %q, want checks-0.8", resp.Rules)
	}
	var foundData, foundUp bool
	for _, a := range resp.Alerts {
		if a.ID != "A5" {
			continue
		}
		if a.Object == "tls:data" && a.Severity == "medium" {
			foundData = true
		}
		if a.Object == "tls:upstream:expiring" && a.Severity == "critical" {
			foundUp = true
		}
		if a.Object == "tls:upstream:healthy" {
			t.Fatalf("unexpected A5 alert for healthy 60-day cert: %+v", a)
		}
	}
	if !foundData || !foundUp {
		t.Fatalf("missing A5 alerts (data=%v, expiring=%v): %+v", foundData, foundUp, resp.Alerts)
	}
}
