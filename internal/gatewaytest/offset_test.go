// The demonstration's offset avoids every port in use or taken by a test.

package gatewaytest

import (
	"net"
	"net/netip"
	"testing"
)

func TestFreeOffsetAvoidsBusyPorts(t *testing.T) {
	// Serial: replaces this process's port block.
	const first = 30500
	usePorts(t, first, first+12)
	busy, err := net.Listen("tcp", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), first+10).String())
	if err != nil {
		t.Fatal(err)
	}
	defer closeChecked(t, busy)
	issuedPorts.seen[first+1] = true
	// Three offsets fit the span of ten ports: the first needs the busy
	// port, the second the taken one.
	addresses := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9000"), netip.MustParseAddrPort("127.0.0.2:9010")}
	// The draw is random, so one round could pass by luck; each round's ports
	// return to the pool when it ends.
	for range 20 {
		t.Run("draw", func(t *testing.T) {
			if got := freeOffset(t, addresses); got != first+2-9000 {
				t.Fatalf("offset %d, want %d", got, first+2-9000)
			}
			if !issuedPorts.seen[first+2] || !issuedPorts.seen[first+12] {
				t.Error("the ports of the offset can be issued again")
			}
		})
	}
}
