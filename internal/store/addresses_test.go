// The blocked address lookup made on every request while the list is not
// empty: it agrees with testing every entry, and its cost is benchmarked.

package store_test

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// fullList is MaxBlockedAddresses entries: IPv4 hosts and /24 ranges and
// IPv6 /64 ranges, the shapes an operator blocks during an incident.
func fullList() store.BlockedAddresses {
	var list store.BlockedAddresses
	for i := 0; list.Len() < store.MaxBlockedAddresses; i++ {
		var text string
		switch i % 3 {
		case 0:
			text = fmt.Sprintf("10.%d.%d.%d/32", i>>16&255, i>>8&255, i&255)
		case 1:
			text = fmt.Sprintf("172.%d.%d.0/24", 16+i>>8&15, i&255)
		default:
			text = fmt.Sprintf("2001:db8:%x:%x::/64", i>>8, i&255)
		}
		list = list.With(store.BlockedAddress{Prefix: netip.MustParsePrefix(text), Reason: "incident", BlockedBy: "admin"})
	}
	return list
}

// scan tests every entry of list, the plain rule the index must agree with.
func scan(list store.BlockedAddresses, addr netip.Addr, now time.Time) bool {
	addr = addr.Unmap()
	for entry := range list.All() {
		if entry.Prefix.Contains(addr) && (entry.ExpiresAt == nil || entry.ExpiresAt.After(now)) {
			return true
		}
	}
	return false
}

// The index answers as a test of every entry would, for covered and
// uncovered addresses of both families, IPv4-mapped addresses, an entry past
// its expiry, at it and a millisecond before it, and a block that still runs
// inside one that has ended.
func TestBlocksMatchesScan(t *testing.T) {
	entries := fullList()
	now := time.Now().Truncate(time.Millisecond) // the store's unit, so an entry can end at now
	past, future, next := now.Add(-time.Minute), now.Add(time.Minute), now.Add(time.Millisecond)
	for text, until := range map[string]*time.Time{"192.0.2.0/24": &past, "198.51.100.7/32": &future, "0.0.0.0/1": &past, "2001:db8::/32": &past,
		"203.0.113.0/24": &now, "203.0.113.64/26": &next} {
		entries = entries.With(store.BlockedAddress{Prefix: netip.MustParsePrefix(text), ExpiresAt: until})
	}
	list := store.NewAddressIndex(entries)
	for _, text := range []string{"10.0.0.0", "10.0.1.2", "10.0.1.3", "172.16.5.9", "172.31.255.1", "192.0.2.10", "198.51.100.7", "203.0.113.5", "203.0.113.70",
		"::ffff:198.51.100.7", "::ffff:172.16.5.9", "2001:db8:0:5::1", "2001:db8:ffff::1", "8.8.8.8", "fe80::1%eth0"} {
		addr := netip.MustParseAddr(text)
		want := scan(entries, addr, now)
		if got := list.Blocks(addr, now); got != want {
			t.Errorf("Blocks(%s) = %v, want %v", text, got, want)
		}
	}
}

// A published list cannot be changed through an entry taken from it: neither
// the list nor its index moves the block's end.
func TestBlockedAddressesKeepExpiry(t *testing.T) {
	t.Parallel()
	now := time.Now()
	end := store.Instant(now.Add(time.Hour))
	prefix := netip.MustParsePrefix("198.51.100.0/24")
	list := store.BlockedAddresses{}.With(store.BlockedAddress{Prefix: prefix, ExpiresAt: new(end)})
	index := store.NewAddressIndex(list)
	found, _ := list.Find(prefix.String())
	*found.ExpiresAt = now.Add(-time.Hour)
	for entry := range list.All() {
		*entry.ExpiresAt = now.Add(-time.Hour)
	}
	if kept, ok := list.Find(prefix.String()); !ok || !kept.ExpiresAt.Equal(end) {
		t.Errorf("the list holds %+v, want the block until %v", kept, end)
	}
	if !index.Blocks(prefix.Addr(), now) {
		t.Error("the index ended the block")
	}
}

// With, Without and Active return changed copies: the published set they start
// from keeps every entry, since requests read it at the same time.
func TestBlockedAddressesChangeCopies(t *testing.T) {
	t.Parallel()
	now := time.Now()
	ended := store.BlockedAddress{Prefix: netip.MustParsePrefix("192.0.2.0/24"), ExpiresAt: new(now.Add(-time.Minute))}
	kept := store.BlockedAddress{Prefix: netip.MustParsePrefix("198.51.100.0/24")}
	list := store.BlockedAddresses{}.With(ended).With(kept)
	for name, tc := range map[string]struct {
		changed store.BlockedAddresses
		want    []string
	}{
		"With":    {list.With(store.BlockedAddress{Prefix: netip.MustParsePrefix("203.0.113.0/24")}), []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"}},
		"Without": {list.Without(kept.Prefix.String()), []string{"192.0.2.0/24"}},
		"Active":  {list.Active(now), []string{"198.51.100.0/24"}},
	} {
		var got []string
		for entry := range tc.changed.All() {
			got = append(got, entry.Range)
		}
		if slices.Sort(got); !slices.Equal(got, tc.want) {
			t.Errorf("%s holds %v, want %v", name, got, tc.want)
		}
	}
	for _, entry := range []store.BlockedAddress{ended, kept} {
		if _, found := list.Find(entry.Prefix.String()); !found {
			t.Errorf("the source set lost %s", entry.Prefix)
		}
	}
	if list.Len() != 2 {
		t.Errorf("the source set holds %d entries, want 2", list.Len())
	}
}

func BenchmarkBlocks(b *testing.B) {
	list := fullList()
	index := store.NewAddressIndex(list)
	now := time.Now()
	for _, tc := range []struct {
		name string
		addr netip.Addr
	}{
		{"miss", netip.MustParseAddr("192.0.2.10")},
		{"hit", netip.MustParseAddr("172.16.5.9")},
		{"miss-v6", netip.MustParseAddr("2001:db8:ffff::1")},
	} {
		b.Run("scan-"+tc.name, func(b *testing.B) {
			for b.Loop() {
				scan(list, tc.addr, now)
			}
		})
		b.Run("index-"+tc.name, func(b *testing.B) {
			for b.Loop() {
				index.Blocks(tc.addr, now)
			}
		})
	}
}
