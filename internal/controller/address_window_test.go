// Timed address blocks: the expiry window, and a retry after it has moved.

package controller

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
	"github.com/Alex-Zechariah-02/apiward/internal/timetest"
)

func TestBlockAddressExpiryWindow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{Administrator: "root"})
	c := e.own(e.controllerConfig())
	n := 0
	block := func(ahead *time.Duration) (store.TransitionRecord, store.BlockedAddress, string, int) {
		n++
		prefix := netip.MustParsePrefix(fmt.Sprintf("198.51.100.%d/32", n))
		entry := store.BlockedAddress{Range: prefix.String(), Prefix: prefix, Reason: "scan"}
		if ahead != nil {
			at := time.Now().Add(*ahead).UTC().Truncate(time.Millisecond)
			entry.ExpiresAt = &at
		}
		digest, err := store.Digest("address.block", entry.Range, sql.NullInt64{}, entry)
		if err != nil {
			t.Fatal(err)
		}
		record := store.TransitionRecord{ID: fmt.Sprintf("admin:root:address-window-%02d", n), Kind: "address.block", Actor: "root", Target: entry.Range, Digest: digest}
		body, status := c.BlockAddress(t.Context(), record, entry)
		return record, entry, string(body), status
	}
	refused := `{"error":"bad_request","field":"expires_at"}`
	for _, tc := range []struct {
		name   string
		ahead  *time.Duration
		status int
	}{
		{"no expiry", nil, http.StatusOK},
		{"too soon", new(store.MinAddressExpiry / 2), http.StatusBadRequest},
		{"inside", new(store.MinAddressExpiry * 2), http.StatusOK},
		{"near the longest", new(store.MaxAddressExpiry - time.Hour), http.StatusOK},
		{"too late", new(store.MaxAddressExpiry + time.Hour), http.StatusBadRequest},
		{"already over", new(-time.Minute), http.StatusBadRequest},
	} {
		_, _, body, status := block(tc.ahead)
		if status != tc.status || (status == http.StatusBadRequest && body != refused) {
			t.Errorf("%s: %d %s", tc.name, status, body)
		}
	}
	margin := 1500 * time.Millisecond
	record, entry, first, status := block(new(store.MinAddressExpiry + margin))
	if status != http.StatusOK {
		t.Fatalf("timed block: %d %s", status, first)
	}
	if err := timetest.Elapse(t.Context(), margin+500*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if body, status := c.BlockAddress(t.Context(), record, entry); status != http.StatusOK || string(body) != first {
		t.Fatalf("retry after the window moved: %d %s, want %s", status, body, first)
	}
}

// A repeated timed block with the same reason and the same expiry instant,
// written in another time zone, keeps the entry already in force. So does one
// finer than the stored millisecond after a restart.
func TestBlockAddressSameExpiryKept(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{Administrator: "root"})
	c := e.own(e.controllerConfig())
	fine := time.Now().Add(time.Hour).UTC().Truncate(time.Millisecond).Add(300 * time.Microsecond)
	prefix := netip.MustParsePrefix("198.51.100.200/32")
	at := time.Now().Add(time.Hour).UTC().Truncate(time.Millisecond)
	blockedAt := func(id string, expires time.Time) time.Time {
		entry := store.BlockedAddress{Range: prefix.String(), Prefix: prefix, Reason: "scan", ExpiresAt: &expires}
		digest, err := store.Digest("address.block", entry.Range, sql.NullInt64{}, entry)
		if err != nil {
			t.Fatal(err)
		}
		record := store.TransitionRecord{ID: "admin:root:" + id, Kind: "address.block", Actor: "root", Target: entry.Range, Digest: digest}
		body, status := c.BlockAddress(t.Context(), record, entry)
		var got struct {
			BlockedAt time.Time `json:"blocked_at"`
		}
		if status != http.StatusOK || json.Unmarshal(body, &got) != nil {
			t.Fatalf("%s: %d %s", id, status, body)
		}
		return got.BlockedAt
	}
	first := blockedAt("same-expiry-1", at)
	if err := timetest.Elapse(t.Context(), 5*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if again := blockedAt("same-expiry-2", at.In(time.FixedZone("UTC+8", 8*3600))); !again.Equal(first) {
		t.Fatalf("the same expiry in another zone replaced the entry: blocked at %v, first %v", again, first)
	}
	first = blockedAt("fine-expiry-1", fine)
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	c = e.own(e.controllerConfig())
	if err := timetest.Elapse(t.Context(), 5*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if again := blockedAt("fine-expiry-2", fine); !again.Equal(first) {
		t.Fatalf("the same fine expiry replaced the entry after a restart: blocked at %v, first %v", again, first)
	}
}
