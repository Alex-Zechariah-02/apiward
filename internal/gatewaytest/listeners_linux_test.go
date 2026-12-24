// The ss output is read in both address families, also on a host without IPv6.

package gatewaytest

import (
	"slices"
	"testing"
)

func TestOwnedPortsReadBothFamilies(t *testing.T) {
	t.Parallel()
	const listing = `LISTEN 0 4096 127.0.0.1:9440 0.0.0.0:* users:(("gateway",pid=71,fd=9))
LISTEN 0 4096 [::1]:9441 [::]:* users:(("gateway",pid=71,fd=10))
LISTEN 0 4096 *:9442 *:* users:(("gateway",pid=71,fd=11))
LISTEN 0 4096 [::1]:9443 [::]:* users:(("other",pid=710,fd=3))
LISTEN 0 4096 [::1]:9444 [::]:*
`
	if got, want := ownedPorts(listing, 71), []string{"9440", "9441", "9442"}; !slices.Equal(got, want) {
		t.Fatalf("ports %v, want %v", got, want)
	}
}
