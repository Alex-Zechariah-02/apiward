// The address classes of upstreams: which addresses a connection may never use, and
// which ones need the operator's word. The compiler asks for literals, the dialer for
// every connection.

package compile

import "net/netip"

// metadata are cloud metadata and platform addresses outside the link-local
// ranges, refused whatever the operator allows (sources in upstream_test.go).
func metadata() [4]netip.Addr {
	return [4]netip.Addr{
		netip.MustParseAddr("fd00:ec2::254"),   // AWS instance metadata over IPv6
		netip.MustParseAddr("fd20:ce::254"),    // Google Cloud metadata server over IPv6
		netip.MustParseAddr("100.100.100.200"), // Alibaba Cloud instance metadata
		netip.MustParseAddr("168.63.129.16"),   // Azure platform endpoint (WireServer)
	}
}

// shared is the shared address space of carrier-grade NAT (RFC 6598).
var shared = netip.MustParsePrefix("100.64.0.0/10")

// IPv6 prefixes whose addresses carry an IPv4 address: NAT64 in the last four
// bytes (RFC 6052 section 2.2), 6to4 after the prefix (RFC 3056 section 2).
var (
	nat64  = netip.MustParsePrefix("64:ff9b::/96")
	tunnel = netip.MustParsePrefix("2002::/16")
)

// special are blocks refused whatever the operator allows. No service is
// reachable on three of them (IANA IPv4 Special-Purpose Address Registry): IETF
// protocol assignments (RFC 6890), benchmarking (RFC 2544) and the reserved
// former class E (RFC 1112). The local translation prefix (RFC 8215) carries an
// IPv4 address at a place that only its network knows.
func special() [4]netip.Prefix {
	return [4]netip.Prefix{
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
	}
}

// Refused reports an address no setting can allow: unspecified, link-local
// (where most cloud metadata services answer), multicast, broadcast, a
// special-purpose block or a named metadata address. IPv4-mapped IPv6
// addresses are unmapped first, and a translation address is refused with the
// IPv4 address it carries.
func Refused(a netip.Addr) bool {
	a = a.Unmap()
	switch raw := a.As16(); {
	case nat64.Contains(a):
		a = netip.AddrFrom4([4]byte(raw[12:]))
	case tunnel.Contains(a):
		a = netip.AddrFrom4([4]byte(raw[2:6]))
	}
	switch {
	case !a.IsValid(), a.IsUnspecified(), a.Is4() && a.As4()[0] == 0,
		a.IsLinkLocalUnicast(), a.IsLinkLocalMulticast(), a.IsMulticast(),
		a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return true
	}
	for _, m := range metadata() {
		if a == m {
			return true
		}
	}
	for _, p := range special() {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Allowed reports whether an upstream connection may use a: never a refused
// address; loopback, private and shared addresses by default; any other
// (public) address only when public is set.
func Allowed(a netip.Addr, public bool) bool {
	a = a.Unmap()
	if Refused(a) {
		return false
	}
	return public || a.IsLoopback() || a.IsPrivate() || shared.Contains(a)
}
