// Blocks of accounts and addresses: a resend's unreadable receipt, a
// mutation before Open and address entries independent of their caller.

package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// STORE_ERROR says only that this request did not complete. When the record
// of an earlier, committed attempt cannot be read, a resend of the same
// change is answered store_error while that change stays in force, so the
// Dashboard must never describe store_error as "nothing changed". Once the
// store can be read, the resend returns the recorded receipt.
func TestStoreErrorOnResendDoesNotMeanNothingChanged(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{Administrator: "root"})
	c := e.own(e.controllerConfig())
	const reason = "store error test"
	request := struct {
		Reason string `json:"reason"`
	}{reason}
	digest, err := store.Digest("account.block", "cust-500", sql.NullInt64{}, request)
	if err != nil {
		t.Fatal(err)
	}
	block := store.TransitionRecord{ID: "admin:root:store-error-resend-01", Kind: "account.block", Actor: "root", Target: "cust-500", Digest: digest}
	receipt, status := c.Block(t.Context(), block, reason)
	if status != http.StatusOK {
		t.Fatalf("block: %d %s", status, receipt)
	}
	// A cancelled request makes the read of the earlier record fail.
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if body, status := c.Block(cancelled, block, reason); status != http.StatusServiceUnavailable || string(body) != `{"error":"store_error"}` {
		t.Fatalf("resend with an unreadable record: %d %s", status, body)
	}
	var failures monitor.Gauge
	for _, gauge := range c.Gauges() {
		if gauge.Name == "gateway_control_store_failures_total" {
			failures = gauge
		}
	}
	if failures.Value != 1 {
		t.Fatalf("failure metric %+v, want gateway_control_store_failures_total 1", failures)
	}
	if _, inForce := c.Blocked().Find("cust-500"); !inForce {
		t.Fatal("the committed block is no longer in force")
	}
	if body, status := c.Block(t.Context(), block, reason); status != http.StatusOK || string(body) != string(receipt) {
		t.Fatalf("resend with a readable record: %d %s, want the receipt %s", status, body, receipt)
	}
}

// Prepare opens nothing, so a controller that was never Opened has no audit
// log; a mutation asked of it is refused 503 rather than panicking.
func TestBlockBeforeOpenIsRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c, err := Prepare(e.controllerConfig(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	record := store.TransitionRecord{ID: "admin:root:before-open", Actor: "root", Target: "cust-500"}
	body, status := c.Block(t.Context(), record, "scan")
	if status != http.StatusServiceUnavailable || string(body) != `{"error":"gateway_unavailable"}` {
		t.Fatalf("block before Open: %d %s, want 503 gateway_unavailable", status, body)
	}
}

// The range a block is stored and answered under comes from the entry's
// masked prefix, never from range text the caller wrote.
func TestBlockAddressStoresMaskedRange(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{Administrator: "root"})
	c := e.own(e.controllerConfig())
	prefix := netip.MustParsePrefix("198.51.100.7/24")
	entry := store.BlockedAddress{Range: prefix.String(), Prefix: prefix, Reason: "scan"}
	digest, err := store.Digest("address.block", entry.Range, sql.NullInt64{}, entry)
	if err != nil {
		t.Fatal(err)
	}
	record := store.TransitionRecord{ID: "admin:root:masked-range", Kind: "address.block", Actor: "root", Target: entry.Range, Digest: digest}
	body, status := c.BlockAddress(t.Context(), record, entry)
	if status != http.StatusOK {
		t.Fatalf("block: %d %s", status, body)
	}
	var receipt store.BlockedAddress
	if err := json.Unmarshal(body, &receipt); err != nil {
		t.Fatalf("receipt: %v", err)
	}
	const masked = "198.51.100.0/24"
	if receipt.Range != masked {
		t.Errorf("receipt range %q, want %q", receipt.Range, masked)
	}
	list := c.Addresses()
	if list == nil {
		t.Fatal("no address list published")
	}
	if _, found := list.Find(masked); !found {
		t.Errorf("no entry stored under %q", masked)
	}
}

// A stored entry's expiry is the controller's own copy: writing the caller's
// value after the block must not move the block's end.
func TestBlockAddressOwnsExpiry(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{Administrator: "root"})
	c := e.own(e.controllerConfig())
	prefix := netip.MustParsePrefix("198.51.100.9/32")
	at := time.Now().Add(time.Hour).UTC().Truncate(time.Millisecond)
	entry := store.BlockedAddress{Range: prefix.String(), Prefix: prefix, Reason: "scan", ExpiresAt: &at}
	digest, err := store.Digest("address.block", entry.Range, sql.NullInt64{}, entry)
	if err != nil {
		t.Fatal(err)
	}
	record := store.TransitionRecord{ID: "admin:root:owned-expiry", Kind: "address.block", Actor: "root", Target: entry.Range, Digest: digest}
	body, status := c.BlockAddress(t.Context(), record, entry)
	if status != http.StatusOK {
		t.Fatalf("block: %d %s", status, body)
	}
	first := at
	*entry.ExpiresAt = first.Add(time.Hour)
	list := c.Addresses()
	if list == nil {
		t.Fatal("no address list published")
	}
	stored, _ := list.Find(prefix.String())
	if stored.ExpiresAt == nil || !stored.ExpiresAt.Equal(first) {
		t.Fatalf("stored expiry moved with the caller's value: %v, want %v", stored.ExpiresAt, first)
	}
}
