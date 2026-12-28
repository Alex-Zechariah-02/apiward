// Both gateway entry points report the same refusal.
package gateway

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

func TestGatewaySchema(t *testing.T) {
	// Serial: capture replaces stderr.
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	s, err := LoadSettings(e.Config)
	if err != nil {
		t.Fatal(err)
	}
	path := s.native.controller.AuditLog
	if err := os.WriteFile(path, []byte("{\"schema\":11}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	want := "security log " + path + " has schema 11, which this version cannot continue"
	lib, err := OpenEmbedded(s, slog.New(slog.DiscardHandler))
	if lib != nil {
		t.Fatalf("accepted schema 11, stopped with %v", lib.Stop(t.Context()))
	}
	if !errors.Is(err, ErrStorage) || err.Error() != want {
		t.Errorf("library: %v, want %s", err, want)
	}
	code, stderr := capture(t, &os.Stderr, func() int { return Main([]string{"run", "--config", e.Config}) })
	for line := range strings.Lines(stderr) {
		var event struct{ Error string }
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			continue // a line for people
		}
		if event.Error == want && code == 1 {
			return
		}
	}
	t.Fatalf("exit %d, diagnostic %s", code, stderr)
}
