// The demo command: Fetch stack setup, start and stop with the native gateway.

package gateway

import (
	"cmp"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// demoPortShift moves this package's demo stack above the span of the demo
// ports (9440-9605): the integration tests run the Fetch stack on the demo
// ports themselves, and the two test binaries may run at the same time.
const demoPortShift = 200

func TestNativeDemoCommands(t *testing.T) {
	// Serial: sets EAT_PORT_OFFSET and uses the demo's fixed ports.
	offset, err := strconv.Atoi(cmp.Or(os.Getenv("EAT_PORT_OFFSET"), "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("EAT_PORT_OFFSET", strconv.Itoa(offset+demoPortShift))
	topology := gatewaytest.ReadTopology(t)
	parent := t.TempDir()
	web := filepath.Join(parent, "web")
	for _, page := range []string{"admin", "demo"} {
		dir := filepath.Join(web, page)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("owned test page"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(parent, "demo")
	args := []string{"setup", "-dir", dir, "-web", web, "-gateway", gatewaytest.Binaries.Plain}
	output, code := gatewaytest.DemoCommand(t, args...)
	if code != 0 || gatewaytest.EnrolmentSecret(t, output) == "" {
		t.Fatalf("native demo setup exit %d", code)
	}
	if _, code := gatewaytest.DemoCommand(t, args...); code != 1 {
		t.Fatal("setup reused an existing directory")
	}
	data, err := os.ReadFile(filepath.Join(dir, "gateway.json"))
	if err != nil {
		t.Fatal(err)
	}
	settings, err := decodeNativeFile(data)
	if err != nil {
		t.Fatalf("generated configuration is not strict native JSON: %v", err)
	}
	// The launch configuration's gateway listeners name the gateway child
	// and give the loopback hosts the demonstration may leave bound.
	gatewayAddrs := []string{settings.Gateway.AdminListen, settings.Data.Listen}
	metrics := defaultMetricsListen
	if settings.Gateway.MetricsListen != nil {
		metrics = *settings.Gateway.MetricsListen
	}
	gatewayAddrs = append(gatewayAddrs, metrics)
	var hosts []string
	var gatewayPorts []string
	for _, address := range gatewayAddrs {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			t.Fatal(err)
		}
		gatewayPorts = append(gatewayPorts, port)
		if !slices.Contains(hosts, host) {
			hosts = append(hosts, host)
		}
	}
	for _, args := range [][]string{
		{"unknown"},
		{"token", "-dir", dir, "-subject", "has spaces"},
		{"token", "-dir", dir, "-subject", "cust-001", "-ttl", "0s"},
		{"token", "-dir", dir, "-subject", "cust-001", "-ttl", "2h"},
		{"reset", "-dir", parent},
		{"run", "-dir", dir},
		{"setup", "-dir", filepath.Join(parent, "failed"), "-web", web, "-gateway", filepath.Join(parent, "absent.exe")},
	} {
		if _, code := gatewaytest.DemoCommand(t, args...); code == 0 {
			t.Fatalf("invalid demo arguments accepted: %v", args)
		}
	}
	if _, err := os.Stat(filepath.Join(parent, "failed")); !os.IsNotExist(err) {
		t.Fatal("failed setup left its directory or signing key")
	}
	retained := `{"msg":"protected admission","admission":"ready","probe":"retained-test-record"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "gateway.log"), []byte(retained), 0o600); err != nil {
		t.Fatal(err)
	}
	for round := range 2 {
		launcher, input, exited, output := gatewaytest.StartDemo(t, dir, web)
		listeners := demoListeners(t, launcher, output, hosts)
		if !strings.Contains(output.String(), "protected admission: bootstrap_locked") {
			t.Fatalf("listener startup mistaken for admission readiness: %s", output)
		}
		tokenOutput, code := gatewaytest.DemoCommand(t, "token", "-dir", dir, "-subject", "cust-001")
		if code != 0 {
			t.Fatal("demo token failed")
		}
		token, _, _ := strings.Cut(tokenOutput, "\n")
		e := &gatewaytest.Env{T: t, DataAddr: topology.Data, Admin: topology.Admin}
		if code, _ := e.Get("/orders", "Authorization", "Bearer "+token); code != http.StatusServiceUnavailable {
			t.Fatalf("bootstrap data plane returned %d", code)
		}
		if _, code := gatewaytest.DemoCommand(t, "reset", "-dir", dir); code != 0 {
			t.Fatal("identified fixture reset failed")
		}
		if output, code := gatewaytest.DemoCommand(t, "events", "-dir", dir, "-last", "2"); code != 0 || !strings.Contains(output, "rotated files were not searched") {
			t.Fatal("events command did not disclose its history boundary")
		}
		input.Close()
		select {
		case err := <-exited:
			if err != nil {
				t.Fatalf("demo graceful exit: %v: %s", err, output)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("demo did not reap its children")
		}
		for _, addr := range listeners {
			if gatewaytest.Dialable(addr) {
				t.Fatalf("demo round %d leaked listener %s", round, addr)
			}
		}
		log, err := os.ReadFile(filepath.Join(dir, "gateway.log"))
		if err != nil || !strings.Contains(string(log), `"msg":"stopped"`) || !strings.Contains(string(log), retained) || strings.Contains(string(log), token) {
			t.Fatal("native gateway did not stop cleanly, or disclosed a token")
		}
	}
	// A gateway crash must stop the launcher and its remaining service children.
	launcher, input, exited, runOutput := gatewaytest.StartDemo(t, dir, web)
	listeners := demoListeners(t, launcher, runOutput, hosts)
	for line := range strings.Lines(runOutput.String()) {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "gateway" && fields[1] == "process" {
			pid, err := strconv.Atoi(fields[2])
			if err != nil {
				t.Fatal(err)
			}
			// A pid printed earlier may have been reused: kill it only while
			// it still holds the gateway child's configured listeners.
			listening := gatewaytest.ListeningPorts(t, pid)
			child := true
			for _, port := range gatewayPorts {
				child = child && slices.Contains(listening, port)
			}
			if !child {
				continue
			}
			process, err := os.FindProcess(pid)
			if err != nil {
				t.Fatal(err)
			}
			if err := process.Kill(); err != nil {
				t.Fatal(err)
			}
		}
	}
	select {
	case err := <-exited:
		if err == nil {
			t.Fatal("gateway crash was reported as a clean demonstration exit")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("gateway crash did not stop the demonstration")
	}
	input.Close()
	for _, addr := range listeners {
		if gatewaytest.Dialable(addr) {
			t.Fatalf("crashed demo leaked listener %s", addr)
		}
	}
	// The gateway starts last, so an error that names it proves that the services ran before the cleanup.
	absent := filepath.Join(parent, "absent.exe")
	if output, code := gatewaytest.DemoCommand(t, "run", "-dir", dir, "-web", web, "-gateway", absent, "-services", gatewaytest.Binaries.Services, "-accounts", gatewaytest.Binaries.Accounts); code != 1 || !strings.Contains(output, absent) {
		t.Fatalf("partial demo startup did not report the absent gateway: status %d\n%s", code, output)
	}
	for _, addr := range listeners {
		if gatewaytest.Dialable(addr) {
			t.Fatalf("partial startup leaked fixture listener %s", addr)
		}
	}
	before := gatewaytest.FileSHA256(t, filepath.Join(dir, topology.Database))
	if err := os.WriteFile(filepath.Join(dir, "caddy.json"), []byte(`{"apps":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, code := gatewaytest.DemoCommand(t, "reset", "-dir", dir); code != 1 {
		t.Fatal("stale Caddy demo was accepted")
	}
	if gatewaytest.FileSHA256(t, filepath.Join(dir, topology.Database)) != before {
		t.Fatal("rejected demo operation changed SQLite state")
	}
}

// demoListeners is every address the launched demonstration may leave bound:
// each port the launcher and the children it printed listened on, on each of
// the launch configuration's hosts.
func demoListeners(t *testing.T, launcher *exec.Cmd, output *gatewaytest.LogBuffer, hosts []string) []string {
	t.Helper()
	ports := gatewaytest.ListeningPorts(t, launcher.Process.Pid)
	for line := range strings.Lines(output.String()) {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[1] == "process" {
			pid, err := strconv.Atoi(fields[2])
			if err != nil {
				t.Fatal(err)
			}
			ports = append(ports, gatewaytest.ListeningPorts(t, pid)...)
		}
	}
	var listeners []string
	for _, port := range ports {
		for _, host := range hosts {
			listeners = append(listeners, host+":"+port)
		}
	}
	return listeners
}
