// ListeningPorts sees a process's TCP listeners in both address families.

package gatewaytest

import (
	"net"
	"os"
	"slices"
	"testing"
)

// An IPv4 and an IPv6 loopback listener of this process are both reported.
func TestListeningPortsSeesBothFamilies(t *testing.T) {
	v6, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer v6.Close()
	v4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer v4.Close()
	ports := ListeningPorts(t, os.Getpid())
	for _, l := range []net.Listener{v4, v6} {
		if port := Port(l.Addr().String()); !slices.Contains(ports, port) {
			t.Errorf("%s (port %s) missing from %v", l.Addr(), port, ports)
		}
	}
}
