// Settings rejected by library mode because the host owns the data listener.

package gateway

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// Library mode refuses data.max_connections_per_address by name, since the
// host program owns the data listener.
func TestEmbeddedRefusesPerAddressCap(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	native := e.NativeSettings()
	gatewaytest.Section(native, "data")["max_connections_per_address"] = 10
	e.WriteNative(native)
	hosted, err := LoadSettings(e.Config)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewJSONHandler(&gatewaytest.LogBuffer{}, nil))
	if lib, err := OpenEmbedded(hosted, logger); !slices.Equal(kinds(err), []error{ErrConfig}) || refused(err) != "data.max_connections_per_address" {
		if lib != nil {
			if err := lib.Stop(context.Background()); err != nil {
				t.Errorf("stopping the embedded gateway: %v", err)
			}
		}
		t.Fatalf("per-address cap for a host's server: %v", err)
	}
}

// Each data-plane setting either reaches a host program's gateway or is
// refused by name, so a setting that only the gateway's own listener applies
// never does nothing in silence. A new setting needs a line here.
func TestHostIgnoredCoversDataSettings(t *testing.T) {
	t.Parallel()
	const applied, ignored = false, true
	classes := map[string]bool{
		"listen":                applied, // required, and never bound
		"listen_all_interfaces": ignored, "tls": ignored, "redirect_http": ignored,
		"max_connections": ignored, "max_connections_per_address": ignored,
		"max_body_bytes": applied, "max_header_bytes": applied, "max_in_flight": applied, "http2": applied,
		"ipv6_rate_prefix": applied, "trusted_proxies": applied, "read_header_timeout": applied,
		"read_timeout": applied, "write_timeout": applied, "idle_timeout": applied,
	}
	for field := range reflect.TypeFor[dataSettings]().Fields() {
		name := field.Tag.Get("json")
		class, listed := classes[name]
		if !listed {
			t.Errorf("data.%s has no class: does a host program's gateway apply it?", name)
			continue
		}
		var d dataSettings
		value := reflect.ValueOf(&d).Elem().FieldByIndex(field.Index)
		switch set := value.Addr().Interface().(type) {
		case *bool:
			*set = true
		case *string:
			*set = "x"
		case *[]string:
			*set = []string{"x"}
		default:
			value.Set(reflect.New(field.Type.Elem())) // every other setting is a pointer
		}
		var want []string
		if class == ignored {
			want = []string{"data." + name}
		}
		if got := hostIgnored(d); !slices.Equal(got, want) {
			t.Errorf("data.%s alone: refused %v, want %v", name, got, want)
		}
	}
}

func TestCallsStateLifecycle(t *testing.T) {
	t.Parallel()
	q := calls{idle: make(chan struct{}, 1)}
	if !q.enter() {
		t.Fatal("enter refused while open")
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := q.wait(cancelled); err == nil {
		t.Fatal("wait succeeded with an active call and cancelled context")
	}
	if callsState(q.state.Load()) != callsClosed || q.enter() {
		t.Fatalf("state after cancelled drain = %d, want callsClosed refusing new calls", q.state.Load())
	}
	done := make(chan error, 1)
	go func() { done <- q.wait(context.Background()) }()
	q.leave()
	if err := <-done; err != nil {
		t.Fatalf("wait after leave: %v", err)
	}
	if callsState(q.state.Load()) != callsClosed {
		t.Fatalf("state after wait = %d, want callsClosed", q.state.Load())
	}
	if q.enter() || q.active.Load() != 0 {
		t.Fatalf("enter after close succeeded or leaked active count %d", q.active.Load())
	}
}

// The host's server hands "OPTIONS *" to the gateway, as the standalone
// server does, instead of answering it itself.
func TestHostServerHandsGeneralOptionsToGateway(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	lib := openEmbedded(e)
	host := httptest.NewUnstartedServer(nil)
	host.Config = lib.Server(nil)
	host.Start()
	defer host.Close()
	conn, err := net.Dial("tcp", host.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "OPTIONS * HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	// The gateway refuses a target not in origin form; net/http would answer 200.
	if err != nil || resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), `"bad_request"`) {
		t.Fatalf("OPTIONS * on the host's server: %d %q %v", resp.StatusCode, body, err)
	}
}
