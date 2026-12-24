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
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(addrs, func(a net.Addr) bool {
		network, ok := a.(*net.IPNet)
		return ok && network.IP.Equal(net.IPv6loopback)
	}) {
		t.Skipf("this host has no IPv6 loopback address in %v", addrs)
	}
	v6, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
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
