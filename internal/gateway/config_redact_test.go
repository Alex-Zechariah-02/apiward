// A refused duration or address: its message names the setting and never the value.

package gateway

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

func TestDurationRefusalRedactsValue(t *testing.T) {
	// Serial: sets APIWARD_TEST_DURATION for the whole process.
	t.Setenv("APIWARD_TEST_DURATION", "duration-secret-value")
	dir := t.TempDir()
	document := configDocument(t, dir, func(s map[string]any) {
		gatewaytest.Section(s, "upstream")["dial_timeout"] = "${APIWARD_TEST_DURATION}"
	})
	_, err := parseConfig(document)
	if !errors.Is(err, errInvalidDuration) {
		t.Fatalf("got %v, want an error matching %v", err, errInvalidDuration)
	}
	want := `upstream.dial_timeout is not a valid duration such as "5s"`
	if got := err.Error(); got != want {
		t.Fatalf("error %q, want %q", got, want)
	}
}

func TestListenRefusalRedactsValue(t *testing.T) {
	// Serial: sets APIWARD_TEST_LISTEN for the whole process.
	t.Setenv("APIWARD_TEST_LISTEN", "listen-secret-value")
	dir := t.TempDir()
	t.Run("data.listen", func(t *testing.T) {
		document := configDocument(t, dir, func(s map[string]any) {
			gatewaytest.Section(s, "data")["listen"] = "${APIWARD_TEST_LISTEN}"
		})
		_, err := parseConfig(document)
		if !errors.Is(err, errInvalidListen) {
			t.Fatalf("got %v, want an error matching %v", err, errInvalidListen)
		}
		want := "data.listen must be a literal IP address of one interface with a port (all interfaces only with data.listen_all_interfaces)"
		if got := err.Error(); got != want {
			t.Fatalf("error %q, want %q", got, want)
		}
	})
	t.Run("gateway.admin_listen", func(t *testing.T) {
		document := configDocument(t, dir, func(s map[string]any) {
			gatewaytest.Section(s, "gateway")["admin_listen"] = "${APIWARD_TEST_LISTEN}"
		})
		cfg, err := parseConfig(document)
		if err != nil {
			t.Fatalf("parseConfig: %v", err)
		}
		err = cfg.controller.Check()
		if !errors.Is(err, controller.ErrAdminListen) {
			t.Fatalf("got %v, want an error matching %v", err, controller.ErrAdminListen)
		}
		want := "admin_listen must be a literal loopback address with a port"
		if got := err.Error(); got != want {
			t.Fatalf("error %q, want %q", got, want)
		}
	})
	t.Run("data.trusted_proxies", func(t *testing.T) {
		document := configDocument(t, dir, func(s map[string]any) {
			gatewaytest.Section(s, "data")["trusted_proxies"] = []any{"${APIWARD_TEST_LISTEN}"}
		})
		_, err := parseConfig(document)
		if got := refused(err); got != "data.trusted_proxies" {
			t.Fatalf("refused setting %q, want data.trusted_proxies (%v)", got, err)
		}
		want := "data.trusted_proxies: entry 0 is not an IP address or CIDR prefix"
		if got := err.Error(); got != want {
			t.Fatalf("error %q, want %q", got, want)
		}
	})
	t.Run("gateway.admin_ui", func(t *testing.T) {
		_, _, err := dashboardFiles(filepath.Join(dir, "admin-ui-secret"), nil)
		if !errors.Is(err, errAdminUI) {
			t.Fatalf("got %v, want %v", err, errAdminUI)
		}
		want := "admin_ui must be a directory holding index.html"
		if got := err.Error(); got != want {
			t.Fatalf("error %q, want %q", got, want)
		}
	})
}
