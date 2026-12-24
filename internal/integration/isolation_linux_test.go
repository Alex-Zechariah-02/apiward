// The admin and metrics listeners stay on loopback although the data plane is
// reached at another address of the host. Linux only: a Windows host firewall
// asks before it lets a test program listen there.

package integration

import (
	"net"
	"net/http"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// hostAddress is an IPv4 address of this host that is not loopback.
func hostAddress(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if network, ok := a.(*net.IPNet); ok && network.IP.To4() != nil && network.IP.IsGlobalUnicast() {
			return network.IP.String()
		}
	}
	t.Fatalf("no address of this host but loopback in %v", addrs)
	return ""
}

func TestAuxiliaryListenersStayOnLoopback(t *testing.T) {
	t.Parallel()
	host := hostAddress(t)
	e := gatewaytest.NewEnv(t)
	e.DataAddr = net.JoinHostPort(host, gatewaytest.Port(e.DataAddr))
	e.WriteConfig(gatewaytest.ConfigOptions{})
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	// The host's address reaches the data plane, so a refusal below is the listener's own.
	if code, _ := e.Get("/a/x"); code != http.StatusOK {
		t.Fatalf("data plane at %s: %d", e.DataAddr, code)
	}
	for name, address := range map[string]string{"admin": e.Admin, "metrics": e.Metrics} {
		if gatewaytest.Dialable(net.JoinHostPort(host, gatewaytest.Port(address))) {
			t.Errorf("the %s listener, set to %s, accepts connections at %s", name, address, host)
		}
	}
}
