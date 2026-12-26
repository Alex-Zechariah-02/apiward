// Loopback addresses for test listeners: free ports below the ephemeral
// ranges, addresses for checks on other interfaces, and a probe whether an
// address accepts a connection.

package gatewaytest

import (
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

// MinPort and MaxPort bound the ports of every test listener.
const (
	MinPort = 20000
	MaxPort = 29999
)

// Block is one test package's part of MinPort-MaxPort. Test packages run at
// the same time, so each has its own.
type Block int

const (
	GatewayPorts Block = iota
	IntegrationPorts
	EmbedPorts
	blockCount
)

// ports returns the first and the last port of b. A block ends where the
// next one starts, so no two share a port.
func (b Block) ports() (first, last int) {
	starts := [...]int{GatewayPorts: MinPort, IntegrationPorts: 24000, EmbedPorts: 29000, blockCount: MaxPort + 1}
	return starts[b], starts[b+1] - 1
}

// issuedPorts are the ports FreeAddr has returned to tests of this process
// that have not ended, from the block first-last that the package's TestMain
// gave Main.
var issuedPorts = struct {
	sync.Mutex
	first, last int
	seen        map[int]bool
}{seen: map[int]bool{}}

// FreeAddr returns a loopback address that was free when checked, for a
// gateway to bind later. Ports come from this process's share of the
// package's block of 20000-29999, below the ranges Linux (32768-60999) and
// Windows (49152-65535) give to outgoing connections, so a connection the
// tests open cannot take the port in the meantime. Test packages run at the
// same time, so each has its own block, and no port is returned again before
// the test that took it ends.
func FreeAddr(t testing.TB) string {
	t.Helper()
	issuedPorts.Lock()
	defer issuedPorts.Unlock()
	first, last := issuedPorts.first, issuedPorts.last
	if first == 0 {
		t.Fatal("no port block: the package's TestMain must call Main")
	}
	// 1000 draws: enough to find a free port in practice, and quick to end a full block.
	for range 1000 {
		port := first + rand.IntN(last-first+1)
		if issuedPorts.seen[port] {
			continue
		}
		address := fmt.Sprintf("127.0.0.1:%d", port)
		if !bindable(address) {
			continue // in use, or reserved by the host
		}
		issue(t, port)
		return address
	}
	t.Fatalf("no free loopback port in %d-%d", first, last)
	return ""
}

// bindable reports whether address can be listened on now.
func bindable(address string) bool {
	l, err := net.Listen("tcp", address)
	if err != nil {
		return false
	}
	return l.Close() == nil
}

// issue marks port as taken until t ends. The caller holds issuedPorts.
func issue(t testing.TB, port int) {
	issuedPorts.seen[port] = true
	t.Cleanup(func() {
		issuedPorts.Lock()
		defer issuedPorts.Unlock()
		delete(issuedPorts.seen, port)
	})
}

// freeOffset returns an offset that moves every one of addresses to a port of
// this process's share that is free now, and takes those ports until t ends.
func freeOffset(t testing.TB, addresses []netip.AddrPort) int {
	t.Helper()
	low, high := math.MaxUint16, 0
	for _, address := range addresses {
		low, high = min(low, int(address.Port())), max(high, int(address.Port()))
	}
	issuedPorts.Lock()
	defer issuedPorts.Unlock()
	first, choices := issuedPorts.first-low, issuedPorts.last-high-(issuedPorts.first-low)+1
	if choices < 1 {
		t.Fatalf("the test ports %d-%d cannot hold addresses that span %d ports", issuedPorts.first, issuedPorts.last, high-low+1)
	}
	for _, step := range rand.Perm(choices) {
		offset := first + step
		taken := func(address netip.AddrPort) bool {
			port := int(address.Port()) + offset
			return issuedPorts.seen[port] || !bindable(net.JoinHostPort(address.Addr().String(), strconv.Itoa(port)))
		}
		if slices.ContainsFunc(addresses, taken) {
			continue
		}
		for _, address := range addresses {
			issue(t, int(address.Port())+offset)
		}
		return offset
	}
	t.Fatalf("no offset puts every address on a free port in %d-%d", issuedPorts.first, issuedPorts.last)
	return 0
}

// portShares is how many shares a test package's block has. Each process of
// the package holds one, so its tests can run from several shells at once.
const portShares = 10

// firstShare is the first of the portShares/2 shares that processes on system
// use. WSL forwards its loopback listeners to Windows and sees no Windows
// port, so a claim in Linux succeeds although a Windows process holds the
// share: the two systems never use the same ones.
func firstShare(system string) int {
	if system == "linux" {
		return portShares / 2
	}
	return 0
}

type narrowBlockError struct {
	first, last, minimum int
}

func (e narrowBlockError) Error() string {
	return fmt.Sprintf("test port block %d-%d is narrower than the minimum of %d ports", e.first, e.last, e.minimum)
}

// claimPorts gives this process the first of its system's shares of first-last
// whose first port no other process holds, and draws from the rest of it. The
// listener it returns holds that first port; the operating system releases
// it when the process ends, even after a crash, so no share stays claimed.
func claimPorts(first, last int) (net.Listener, error) {
	// A share holds one port for the lock and needs at least one to draw.
	if last-first+1 < 2*portShares {
		return nil, narrowBlockError{first: first, last: last, minimum: 2 * portShares}
	}
	span := (last - first + 1) / portShares
	for share := range portShares / 2 {
		start := first + (firstShare(runtime.GOOS)+share)*span
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", start))
		if err != nil {
			continue // another process holds this share, or the host reserves the port
		}
		issuedPorts.Lock()
		defer issuedPorts.Unlock()
		issuedPorts.first, issuedPorts.last = start+1, start+span-1
		return l, nil
	}
	return nil, fmt.Errorf("every share of test ports %d-%d is held by another test process", first, last)
}

func Port(addr string) string {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		panic(fmt.Errorf("%q is not a host:port address: %w", addr, err))
	}
	return p
}

// The separate-network probe also isolates its port by the configured offset. Its
// optional host firewall rule must match this address and the test binary.
func WSLDataAddress(t *testing.T, host string) string {
	t.Helper()
	return net.JoinHostPort(host, Port(DemoTestAddress(t, "127.0.0.1:18443")))
}

// Dialable reports whether a TCP connection to addr succeeds.
func Dialable(addr string) bool {
	// A loopback connect answers at once; 200 ms keeps each probe short.
	conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
	if err != nil {
		return false
	}
	return conn.Close() == nil
}
