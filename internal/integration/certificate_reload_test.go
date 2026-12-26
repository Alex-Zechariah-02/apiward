// The data listener's certificate is replaced through the ways an operator has:
// a reload over the Admin API and, where the system has it, SIGHUP.

package integration

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

func TestCertificateReload(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	certFile, keyFile, _ := writeTestCert(t, e.Dir, "first", 90*24*time.Hour)
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(read(certFile))
	// replace writes a new certificate, named name, over the configured files.
	replace := func(name string) {
		t.Helper()
		newCert, newKey, _ := writeTestCert(t, e.Dir, name, 90*24*time.Hour)
		roots.AppendCertsFromPEM(read(newCert))
		for from, to := range map[string]string{newCert: certFile, newKey: keyFile} {
			if err := os.WriteFile(to, read(from), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	settings := e.NativeSettings()
	gatewaytest.Section(settings, "data")["tls"] = map[string]any{"files": map[string]any{"certificate_file": certFile, "key_file": keyFile}}
	e.WriteNative(settings)
	e.Start(gatewaytest.Binaries.Plain)
	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	// served is the name of the certificate that a new connection gets.
	served := func() string {
		t.Helper()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", e.DataAddr, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].Subject.CommonName
	}
	reload := func(key string) {
		t.Helper()
		if code, body, _ := e.As(admin, http.MethodPost, "/admin/keys/reload", "", "Idempotency-Key", key); code != http.StatusOK {
			t.Fatalf("reload: %d %s", code, body)
		}
	}
	if got := served(); got != "first" {
		t.Fatalf("the gateway serves %q", got)
	}
	replace("second")
	if err := os.WriteFile(keyFile, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	reload("reload-certificate-bad")
	if got := served(); got != "first" {
		t.Fatalf("a reload of a bad key left %q", got)
	}
	replace("third")
	reload("reload-certificate-good")
	if got := served(); got != "third" {
		t.Fatalf("after a reload the gateway serves %q", got)
	}
	if runtime.GOOS == "windows" {
		return // no SIGHUP there
	}
	replace("fourth")
	if err := e.Process.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	gatewaytest.WaitFor(t, time.Now().Add(10*time.Second), "the certificate of the reload by SIGHUP", func() bool { return served() == "fourth" })
}
