// Isolation of a running gateway: no administration on the data plane, fault
// injection only in the fault build, and no bypass from a separate network.

package integration

import (
	"bytes"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

func nativeAdminPaths() []string {
	return []string{"/config/", "/load", "/stop", "/id/x", "/debug/pprof/", "/reverse_proxy/upstreams", "/adapt", "/pki/ca/local", "/metrics"}
}

// assertListeners checks that the running gateway listens on its data, admin
// and metrics ports and on no other.
func assertListeners(e *gatewaytest.Env) {
	e.T.Helper()
	ports := gatewaytest.ListeningPorts(e.T, e.Process.Process.Pid)
	want := []string{gatewaytest.Port(e.DataAddr), gatewaytest.Port(e.Admin), gatewaytest.Port(e.Metrics)}
	slices.Sort(ports)
	slices.Sort(want)
	if !slices.Equal(ports, want) {
		e.T.Fatalf("listening ports %v, want exactly the data, admin and metrics ports %v", ports, want)
	}
}

func TestNativeAdministrationIsAbsent(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	overrideAdmin := gatewaytest.FreeAddr(t)
	e.Start(gatewaytest.Binaries.Plain, "CADDY_ADMIN="+overrideAdmin)
	before := e.Status()

	assertListeners(e)

	for _, addr := range []string{"127.0.0.1:2019", overrideAdmin} {
		if gatewaytest.Dialable(addr) {
			t.Fatalf("native admin address %s accepts connections", addr)
		}
	}

	// The admin listener serves only the project Admin API: Caddy's native
	// paths do not exist there, with or without an administrator session.
	for _, path := range nativeAdminPaths() {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			if code, _ := e.Request(method, path, "application/json", `{}`); code != http.StatusNotFound {
				t.Fatalf("%s %s on the data plane: %d, want 404", method, path, code)
			}
			if code, _, _ := e.AdminSend(method, path, `{}`, "Origin", e.AdminOrigin()); code != http.StatusNotFound {
				t.Fatalf("%s %s on the admin listener without a session: %d", method, path, code)
			}
			if code, _ := e.AdminRaw(method, path, `{}`); code != http.StatusNotFound {
				t.Fatalf("%s %s on the admin listener with a session: %d", method, path, code)
			}
		}
	}
	e.AssertReceipts(0, 0, 0)

	// A production binary has no whole-policy publication route: neither the
	// earlier bearer-secret channel nor the test publication hook exists.
	change := string(gatewaytest.MustJSON(controller.Change{ID: "x", Expected: 1, Policy: gatewaytest.MustJSON(e.Policy(e.A, true))}))
	for _, path := range []string{"/publish", "/test/publish", "/admin/publish", "/admin/activate", "/admin/policy"} {
		if code, _ := e.AdminRaw(http.MethodPost, path, change); code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s on the admin listener: %d", path, code)
		}
	}
	if after := e.Status(); after.Generation != before.Generation {
		t.Fatalf("probes changed the generation to %s", after.Generation)
	}
	if code, _ := e.Get("/b/x"); code != http.StatusNotFound {
		t.Fatalf("operation outside the policy after the probes: %d", code)
	}

	// The guarded blocked-accounts API still works, and blocking an account
	// changes neither the revision nor the effective generation.
	code, body, _ := e.HarnessCall(http.MethodPut, "/admin/blocked-accounts/probe-01", `{"reason":"test containment"}`,
		"If-Match", `"r1"`, "Idempotency-Key", "native-admin-probe-1")
	if code != http.StatusOK {
		t.Fatalf("authorised account block: %d %s", code, body)
	}
	if after := e.Status(); after.Revision != before.Revision || after.Generation != before.Generation {
		t.Fatalf("account containment changed policy: %+v", after)
	}
	if code, body, _ := e.HarnessCall("GET", "/admin/blocked-accounts", ""); code != http.StatusOK || !strings.Contains(body, "probe-01") {
		t.Fatalf("containment not published: %d %s", code, body)
	}
}

// The fault-injection controls are compiled only into the binaries built with
// the faultinject tag. The production binaries hold none of the environment
// variable names that select them; the fault binaries hold every one, so the
// check cannot pass merely because the names are spelt differently.
func TestFaultInjectionOnlyInFaultBuild(t *testing.T) {
	t.Parallel()
	plain, err := os.ReadFile(gatewaytest.Binaries.Plain)
	if err != nil {
		t.Fatal(err)
	}
	fault, err := os.ReadFile(gatewaytest.Binaries.Fault)
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile(filepath.Join("..", "fault", "fault.go"))
	if err != nil {
		t.Fatal(err)
	}
	names := regexp.MustCompile(`"GATEWAY_[A-Z_]+"`).FindAllString(string(source), -1)
	if !slices.Contains(names, `"GATEWAY_FAULT_ARMED"`) {
		t.Fatalf("the settings read from the fault package are %v, without GATEWAY_FAULT_ARMED", names)
	}
	for _, quoted := range names {
		name := strings.Trim(quoted, `"`)
		if bytes.Contains(plain, []byte(name)) {
			t.Errorf("the production binary contains %s", name)
		}
		if !bytes.Contains(fault, []byte(name)) {
			t.Errorf("the fault-injection binary lacks %s", name)
		}
	}
}

// TestBypassFromSeparateNetwork probes from WSL, a separate network position.
// The gateway must be reachable from there (the positive control), while the
// upstreams, the fixture APIs, their control listeners and the controller
// listener must not be, by any address. It needs
// WSL with curl and the host firewall rule, so it runs only when
// GATEWAY_TEST_WSL is set.
func TestBypassFromSeparateNetwork(t *testing.T) {
	// Serial: a fixed port and a fixed copy of the gateway program.
	if os.Getenv("GATEWAY_TEST_WSL") == "" {
		t.Skip("set GATEWAY_TEST_WSL=1 to probe from WSL")
	}
	host := wslHostAddress(t)
	wslGatewayBinary := filepath.Join(os.Getenv("LOCALAPPDATA"), "EAT40005", "wsl-test", "gateway.exe")
	copyFile(t, gatewaytest.Binaries.Plain, wslGatewayBinary)

	e := gatewaytest.NewEnv(t)
	e.DataAddr = gatewaytest.WSLDataAddress(t, host)
	e.WriteConfig(gatewaytest.ConfigOptions{})
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(wslGatewayBinary)

	token := gatewaytest.Issuer.TokenFor(t, "alice")
	if got := fromWSL(t, e.DataAddr, "/a/x", "Authorization: Bearer "+token); got != "200" {
		t.Fatalf("positive control: WSL to gateway returned %q, want 200", got)
	}
	e.AssertReceipts(1, 0, 0)
	if got := fromWSL(t, e.DataAddr, "/a/x"); got != "401" {
		t.Fatalf("protected operation without a token from WSL returned %q, want 401", got)
	}
	if got := fromWSL(t, e.DataAddr, "/a/x", "X-Gateway-Subject: alice", "X-Gateway-Roles: WRITER"); got != "401" {
		t.Fatalf("forged identity headers from WSL returned %q, want 401", got)
	}
	if got := fromWSL(t, e.DataAddr, "/d"); got != "403" {
		t.Fatalf("denied operation from WSL returned %q, want 403", got)
	}
	e.AssertReceipts(1, 0, 0)

	targets := map[string]string{"controller": e.Admin, "A": e.A.Addr, "B": e.B.Addr, "C": e.C.Addr}
	fixtures := gatewaytest.StartFixtures(t)
	for name, f := range fixtures {
		targets[name] = f.Addr
		targets[name+" control"] = f.Control
	}
	for name, addr := range targets {
		for _, h := range []string{host, "127.0.0.1"} {
			target := net.JoinHostPort(h, gatewaytest.Port(addr))
			if got := fromWSL(t, target, "/a/x"); got != "000" {
				t.Fatalf("%s reachable from WSL at %s (HTTP %s)", name, target, got)
			}
		}
	}
	e.AssertReceipts(1, 0, 0)

	// Unreachable must mean blocked, not stopped: every listener probed above
	// still answers locally.
	if code, _ := e.Get("/a/x", "Authorization", "Bearer "+token); code != http.StatusOK {
		t.Fatalf("gateway no longer answers locally: %d", code)
	}
	for _, rc := range []*gatewaytest.Receiver{e.A, e.B, e.C} {
		if !gatewaytest.Dialable(rc.Addr) {
			t.Fatalf("receiver %s stopped during the probe", rc.Name)
		}
	}
	for name, f := range fixtures {
		if f.State().Service != name || !gatewaytest.Dialable(f.Addr) {
			t.Fatalf("fixture %s stopped during the probe", name)
		}
	}
	if s := e.Status(); s.Generation == "" {
		t.Fatal("controller listener no longer answers locally")
	}
}

// wslHostAddress returns the Windows host address as routed from WSL.
func wslHostAddress(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("wsl.exe", "-e", "ip", "route", "show", "default").Output()
	if err != nil {
		t.Fatalf("reading WSL default route: %v", err)
	}
	fields := strings.Fields(string(bytes.ReplaceAll(out, []byte{0}, nil)))
	if len(fields) < 3 || fields[0] != "default" || fields[1] != "via" {
		t.Fatalf("unexpected WSL default route %q", out)
	}
	return fields[2]
}

const (
	connectFailed    = 7
	operationTimeout = 28
)

// fromWSL requests addr+path with curl inside WSL, sending any given header
// lines, and returns the HTTP status; "000" means no connection was made.
func fromWSL(t *testing.T, addr, path string, headers ...string) string {
	t.Helper()
	args := []string{"-e", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5"}
	for _, h := range headers {
		args = append(args, "-H", h)
	}
	out, err := exec.Command("wsl.exe", append(args, "http://"+addr+path)...).Output()
	status := strings.TrimSpace(string(out))
	if err != nil {
		var exit *exec.ExitError
		blocked := errors.As(err, &exit) && (exit.ExitCode() == connectFailed || exit.ExitCode() == operationTimeout)
		if !blocked || status != "000" {
			t.Fatalf("curl in WSL: %v", err)
		}
	}
	return status
}
