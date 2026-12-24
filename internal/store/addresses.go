// The blocked address list: client address ranges refused at ingress,
// changed by control transitions like the blocked accounts list.

package store

import (
	"context"
	"database/sql"
	"errors"
	"iter"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// MaxBlockedAddresses bounds the list, which is checked on every request.
const MaxBlockedAddresses = 1024

// Bounds of an entry's optional expiry, from the time it is written.
const (
	MinAddressExpiry = time.Minute
	MaxAddressExpiry = 30 * 24 * time.Hour
)

// BlockedAddress is one blocked range. ExpiresAt nil means until unblocked.
type BlockedAddress struct {
	Range     string       `json:"range"`
	Reason    string       `json:"reason"`
	BlockedBy string       `json:"blocked_by"`
	BlockedAt time.Time    `json:"blocked_at"`
	ExpiresAt *time.Time   `json:"expires_at"`
	Prefix    netip.Prefix `json:"-"`
}

// Active reports whether the entry applies at now.
func (b BlockedAddress) Active(now time.Time) bool {
	return active(b.ExpiresAt, now)
}

// Instant is t as the store keeps it: in UTC, to the millisecond. A time made
// with it is equal to itself after a restart.
func Instant(t time.Time) time.Time { return t.UTC().Truncate(time.Millisecond) }

// Owned is the entry as it is stored: keyed by its masked prefix, with its
// own copy of the expiry as an Instant, so the caller's later writes cannot change it.
func (b BlockedAddress) Owned() BlockedAddress {
	b.Prefix = b.Prefix.Masked()
	b.Range = b.Prefix.String()
	if b.ExpiresAt != nil {
		b.ExpiresAt = new(Instant(*b.ExpiresAt))
	}
	return b
}

// active is the one expiry rule of a block: no expiry, or now before it.
func active(expires *time.Time, now time.Time) bool {
	return expires == nil || now.Before(*expires)
}

// BlockedAddresses is an immutable set of blocked ranges keyed by range,
// published independently of policy. With, Without and Active return changed
// copies, and every entry given or taken is Owned; the zero value is the
// empty set.
type BlockedAddresses struct {
	entries map[string]BlockedAddress
}

// Find returns the entry of the canonical range, if it is in the set.
func (b BlockedAddresses) Find(cidr string) (BlockedAddress, bool) {
	entry, found := b.entries[cidr]
	if !found {
		return BlockedAddress{}, false
	}
	return entry.Owned(), true
}

func (b BlockedAddresses) Len() int { return len(b.entries) }

// All yields the entries in no particular order.
func (b BlockedAddresses) All() iter.Seq[BlockedAddress] {
	return func(yield func(BlockedAddress) bool) {
		for _, entry := range b.entries {
			if !yield(entry.Owned()) {
				return
			}
		}
	}
}

// With returns a copy of the set holding entry in place of any earlier entry
// for its range.
func (b BlockedAddresses) With(entry BlockedAddress) BlockedAddresses {
	entry = entry.Owned()
	next := make(map[string]BlockedAddress, len(b.entries)+1)
	maps.Copy(next, b.entries)
	next[entry.Range] = entry
	return BlockedAddresses{entries: next}
}

// Without returns a copy of the set without the canonical range.
func (b BlockedAddresses) Without(cidr string) BlockedAddresses {
	next := maps.Clone(b.entries)
	delete(next, cidr)
	return BlockedAddresses{entries: next}
}

// Active returns a copy of the set without the entries that ended by now.
func (b BlockedAddresses) Active(now time.Time) BlockedAddresses {
	next := maps.Clone(b.entries)
	maps.DeleteFunc(next, func(_ string, entry BlockedAddress) bool { return !entry.Active(now) })
	return BlockedAddresses{entries: next}
}

// AddressIndex answers Blocks for one published list without testing every
// entry: it maps each canonical prefix to its expiry and probes one prefix
// per distinct prefix length in the list. It is immutable after it is built.
type AddressIndex struct {
	// ranges maps each prefix to its expiry, nil for none; v4 and v6 hold
	// the distinct prefix lengths of each family.
	ranges map[netip.Prefix]*time.Time
	v4, v6 []int
}

func (index *AddressIndex) Len() int { return len(index.ranges) }

func NewAddressIndex(list BlockedAddresses) *AddressIndex {
	index := &AddressIndex{ranges: make(map[netip.Prefix]*time.Time, list.Len())}
	for entry := range list.All() {
		prefix := entry.Prefix
		index.ranges[prefix] = entry.ExpiresAt
		if prefix.Addr().Is4() {
			index.v4 = append(index.v4, prefix.Bits())
		} else {
			index.v6 = append(index.v6, prefix.Bits())
		}
	}
	slices.Sort(index.v4)
	slices.Sort(index.v6)
	index.v4, index.v6 = slices.Compact(index.v4), slices.Compact(index.v6)
	return index
}

// Blocks reports whether an active entry covers the address.
func (index *AddressIndex) Blocks(addr netip.Addr, now time.Time) bool {
	addr = addr.Unmap()
	lengths := index.v6
	if addr.Is4() {
		lengths = index.v4
	}
	for _, bits := range lengths {
		prefix, err := addr.Prefix(bits)
		if err != nil {
			continue
		}
		if expires, found := index.ranges[prefix]; found && active(expires, now) {
			return true
		}
	}
	return false
}

// BlockRange returns the canonical CIDR range of an entry key: host bits zero,
// IPv4-mapped IPv6 written as IPv4. A range not already in that form is
// refused, so one range has one stored key.
func BlockRange(text string) (netip.Prefix, bool) {
	prefix, ok := policy.ParseRange(text)
	if !ok {
		return netip.Prefix{}, false
	}
	if mapped, err := netip.ParsePrefix(text); err == nil && mapped.Addr().Is4In6() {
		return prefix, true
	}
	return prefix, prefix.String() == text
}

// BlockedAddresses reads the list, refusing rows the schema cannot express.
func (s *DB) BlockedAddresses(ctx context.Context) (result BlockedAddresses, err error) {
	// One row past the bound is read, so an oversized table is refused
	// without being read whole.
	rows, err := s.db.QueryContext(ctx, `SELECT cidr, reason, blocked_by, blocked_at, expires_at FROM blocked_address LIMIT ?`, MaxBlockedAddresses+1)
	if err != nil {
		return BlockedAddresses{}, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	entries := map[string]BlockedAddress{}
	for rows.Next() {
		var entry BlockedAddress
		var at int64
		var expires sql.NullInt64
		if err := rows.Scan(&entry.Range, &entry.Reason, &entry.BlockedBy, &at, &expires); err != nil {
			return BlockedAddresses{}, err
		}
		prefix, ok := BlockRange(entry.Range)
		if !ok || prefix.String() != entry.Range || !IsAdminName(entry.BlockedBy) || !ValidBlockReason(entry.Reason) {
			return BlockedAddresses{}, errors.New("invalid blocked address")
		}
		entry.Prefix, entry.BlockedAt, entry.ExpiresAt = prefix, storedTime(at), optionalTime(expires)
		entries[entry.Range] = entry
	}
	if err := rows.Err(); err != nil {
		return BlockedAddresses{}, err
	}
	if len(entries) > MaxBlockedAddresses {
		return BlockedAddresses{}, errors.New("too many blocked addresses")
	}
	return BlockedAddresses{entries: entries}, nil
}

// SaveBlockedAddress writes one entry and removes expired ones in tx.
func SaveBlockedAddress(ctx context.Context, tx *sql.Tx, entry BlockedAddress, now time.Time) error {
	if err := dropExpired(ctx, tx, now); err != nil {
		return err
	}
	var expires sql.NullInt64
	if entry.ExpiresAt != nil {
		expires = sql.NullInt64{Int64: entry.ExpiresAt.UnixMilli(), Valid: true}
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO blocked_address (cidr, reason, blocked_by, blocked_at, expires_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(cidr) DO UPDATE SET reason=excluded.reason, blocked_by=excluded.blocked_by, blocked_at=excluded.blocked_at, expires_at=excluded.expires_at`,
		entry.Range, entry.Reason, entry.BlockedBy, entry.BlockedAt.UnixMilli(), expires)
	return err
}

// DeleteBlockedAddress removes one entry and expired ones in tx.
func DeleteBlockedAddress(ctx context.Context, tx *sql.Tx, cidr string, now time.Time) error {
	if err := dropExpired(ctx, tx, now); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM blocked_address WHERE cidr = ?`, cidr)
	return err
}

func dropExpired(ctx context.Context, tx *sql.Tx, now time.Time) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM blocked_address WHERE expires_at IS NOT NULL AND expires_at <= ?`, now.UnixMilli())
	return err
}
