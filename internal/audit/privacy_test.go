// Tests of client address privacy: prefix mode never records an address it
// could not mask, and the hash mode never records the address itself.

package audit

import (
	"strings"
	"testing"
)

func TestPrivacyNeverRecordsAnUnmaskedAddress(t *testing.T) {
	t.Parallel()
	prefix := Privacy{Mode: AddressPrefix}
	for _, tc := range []struct{ text, want string }{
		{"192.0.2.77", "192.0.2.0/24"},
		{"2001:db8:1:2::7", "2001:db8:1::/48"},
		{"::ffff:192.0.2.77", "192.0.2.0/24"},
		{"not an address", ""},
		{"192.0.2.77:443", ""},
		{"", ""},
	} {
		if got := prefix.address(tc.text); got != tc.want {
			t.Errorf("prefix %q = %q, want %q", tc.text, got, tc.want)
		}
	}
	hash := Privacy{Mode: AddressHash, Key: []byte(strings.Repeat("k", MinAddressKey))}
	if got := hash.address("not an address"); !strings.HasPrefix(got, "hmac:") {
		t.Errorf("hash of unparsed text = %q", got)
	}
	if got := (Privacy{Mode: "unknown"}).address("192.0.2.77"); got != "" {
		t.Errorf("unknown mode = %q, want no address", got)
	}
	shortKey := Privacy{Mode: AddressHash, Key: []byte(strings.Repeat("k", MinAddressKey-1))}
	if got := shortKey.address("192.0.2.77"); got != "" {
		t.Errorf("short hash key = %q, want no address", got)
	}
}
