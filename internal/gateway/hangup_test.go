// SIGHUP makes the run command serve the certificate that its files hold now.

package gateway

import (
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

func TestHangupReloadsTheCertificate(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	host, _, err := net.SplitHostPort(e.DataAddr)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(e.Dir, "data.crt"), filepath.Join(e.Dir, "data.key")
	writeCertificate(t, certFile, keyFile, host, 1)
	settings := e.NativeSettings()
	gatewaytest.Section(settings, "data")["tls"] = map[string]any{"files": map[string]any{"certificate_file": certFile, "key_file": keyFile}}
	e.WriteNative(settings)
	cfg, err := loadNativeConfig(e.Config)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	g, err := startNative(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	hangups, stops, status := make(chan os.Signal), make(chan os.Signal, 1), make(chan int, 1)
	go func() { status <- g.serve(hangups, stops, newDiagnostics(io.Discard), logger) }()
	writeCertificate(t, certFile, keyFile, host, 2)
	hangups <- syscall.SIGHUP
	stops <- os.Interrupt // taken once the reload is done
	select {
	case got := <-status:
		if got != exitStopped {
			t.Errorf("exit status %d, want %d", got, exitStopped)
		}
	case <-time.After(requestTimeout):
		t.Fatal("the gateway did not stop")
	}
	if serial := g.certificate.current.Load().Leaf.SerialNumber.Int64(); serial != 2 {
		t.Errorf("the certificate served after SIGHUP is number %d, want 2", serial)
	}
	log, err := os.ReadFile(e.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(log), "tls.reloaded"); n != 1 {
		t.Errorf("%d records of the reload, want 1", n)
	}
}
