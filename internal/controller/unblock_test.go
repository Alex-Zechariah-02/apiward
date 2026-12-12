// A reviewed delete must compare the current block after checking its receipt.
package controller

import (
	"database/sql"
	"net/http"
	"net/netip"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

func TestUnblockPrecondition(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{store.KindAccountUnblock, store.KindAddressUnblock} {
		t.Run(kind, func(t *testing.T) {
			e := newEnv(t)
			storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{Administrator: "root"})
			c := e.own(e.controllerConfig())
			ctx := t.Context()
			prefix := netip.MustParsePrefix("203.0.113.0/24")
			address := store.BlockedAddress{Range: prefix.String(), Prefix: prefix}
			target := "cust-002"
			if kind == store.KindAddressUnblock {
				target = address.Range
			}
			checked := func(tag string, err error) string {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
				return tag
			}
			block := func(reason string) string {
				t.Helper()
				record := store.TransitionRecord{ID: reason, Actor: "root", Target: target, Digest: reason}
				if kind == store.KindAddressUnblock {
					entry := address
					entry.Reason = reason
					if body, code := c.BlockAddress(ctx, record, entry); code != http.StatusOK {
						t.Fatalf("block range %d: %s", code, body)
					}
					return checked(store.BlockTag((*c.Addresses())[target]))
				}
				if body, code := c.Block(ctx, record, reason); code != http.StatusOK {
					t.Fatalf("block subject %d: %s", code, body)
				}
				entry, found := c.Blocked().Find(target)
				if !found {
					t.Fatal("missing account block")
				}
				return checked(store.BlockTag(entry))
			}
			remove := func(id, tag string, want int) string {
				t.Helper()
				var match *string
				if tag != "" {
					match = &tag
				}
				digest, err := store.Digest(kind, target, sql.NullInt64{}, match)
				if err != nil {
					t.Fatal(err)
				}
				record := store.TransitionRecord{ID: id, Actor: "root", Target: target, Digest: digest}
				var body []byte
				var code int
				if kind == store.KindAddressUnblock {
					body, code = c.UnblockAddress(ctx, record, address, match)
				} else {
					body, code = c.Unblock(ctx, record, match)
				}
				if code != want {
					t.Fatalf("%s delete got %d %s, want %d", id, code, body, want)
				}
				return string(body)
			}
			old := block("original")
			current := block("replacement")
			remove("stale", old, http.StatusPreconditionFailed)
			refused, found, err := c.store.Transition(ctx, "stale")
			if err != nil || !found || refused.Reason != reasonPrecondition || !refused.Audited {
				t.Fatalf("missing audited precondition refusal: %+v, %v", refused, err)
			}
			first := remove("match", current, http.StatusOK)
			remove("stale", old, http.StatusPreconditionFailed)
			remove("missing", current, http.StatusNotFound)
			remove("absent", "", http.StatusNotFound)
			next := block("again")
			if remove("match", current, http.StatusOK) != first {
				t.Fatal("replay changed the original receipt")
			}
			remove("match", next, http.StatusUnprocessableEntity)
			remove("plain", "", http.StatusOK)
			legacy, err := store.Digest(kind, target, sql.NullInt64{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			plain, found, err := c.store.Transition(ctx, "plain")
			if err != nil || !found || plain.Digest != legacy {
				t.Fatalf("unconditional delete changed the legacy digest: %v", err)
			}
			remove("gone", "", http.StatusNotFound)
		})
	}
}
