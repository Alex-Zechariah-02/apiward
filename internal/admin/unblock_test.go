// Exercise block list validators and conditional deletes through the Admin handlers.
package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

type blockRoute struct {
	path, field, target string
	list, put, remove   adminHandler
}

func blockRoutes(s *Server) []blockRoute {
	return []blockRoute{
		{"/admin/blocked-accounts", "subject", "cust-002", s.handleBlockedAccounts, s.handleBlockAccount, s.handleUnblockAccount},
		{"/admin/blocked-addresses", "range", "203.0.113.0/24", s.handleBlockedAddresses, s.handleBlockAddress, s.handleUnblockAddress},
	}
}

func (route blockRoute) write(t *testing.T, key, body string, want int, tags ...string) string {
	t.Helper()
	method, handler := http.MethodDelete, route.remove
	if body != "" {
		method, handler = http.MethodPut, route.put
	}
	r := httptest.NewRequest(method, route.path, strings.NewReader(body))
	r.SetPathValue(route.field, route.target)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "block-operation-"+key)
	for _, tag := range tags {
		r.Header.Add("If-Match", tag)
	}
	reply := httptest.NewRecorder()
	handler(reply, r, caller{admin: store.Administrator{Name: "root", Permissions: store.PermAll}})
	if reply.Code != want {
		t.Fatalf("%s %s %s got %d %s, want %d", method, route.path, key, reply.Code, reply.Body, want)
	}
	return reply.Body.String()
}

func (route blockRoute) tag(t *testing.T, reason string) string {
	t.Helper()
	reply := listed(route.list, route.path)
	var page struct {
		Items []struct{ ETag, Reason string }
	}
	if err := json.Unmarshal(reply.Body.Bytes(), &page); err != nil || reply.Code != http.StatusOK {
		t.Fatalf("list %d: %v", reply.Code, err)
	}
	if len(page.Items) != 1 || page.Items[0].Reason != reason {
		t.Fatalf("want one block for %q, got %s", reason, reply.Body)
	}
	tag := page.Items[0].ETag
	if !regexp.MustCompile(`^"[a-fA-F0-9]+"$`).MatchString(tag) {
		t.Fatalf("block lacks a strong quoted hex etag: %s", reply.Body)
	}
	return tag
}

const (
	firstBlock = `{"reason":"first"}`
	nextBlock  = `{"reason":"next"}`
)

// The digest of an unblock without If-Match is stored with its transition, so
// a client that resends one after an upgrade must meet the same value: the
// SHA-256 of "<kind>|<target>|false|0|null".
func TestPlainUnblockDigest(t *testing.T) {
	t.Parallel()
	s := testServer(openSeeded(t, storetest.Options{Administrator: "root"}, nil))
	for _, tc := range []struct{ kind, target, digest string }{
		{store.KindAccountUnblock, "cust-002", "74833dde07a5aa1ed4fb58844ae843fafd9715c5f2d2446cd81519b72813cdee"},
		{store.KindAddressUnblock, "203.0.113.0/24", "e9b732d81aab638c0e21aa250e5e84137e5f74d4aaa02e4775db56c124afc1a4"},
	} {
		w := httptest.NewRecorder()
		who := caller{admin: store.Administrator{Name: "root", Permissions: store.PermAll}}
		record, _, ok := s.unblock(w, httptest.NewRequest(http.MethodDelete, "/admin/blocked", nil), who, "plain-unblock-key", tc.kind, tc.target)
		if !ok || record.Digest != tc.digest {
			t.Errorf("%s: accepted %v, digest %s, want %s", tc.kind, ok, record.Digest, tc.digest)
		}
	}
}

func TestChangesBlocks(t *testing.T) {
	t.Parallel()
	s := testServer(openSeeded(t, storetest.Options{Administrator: "root"}, nil))
	for _, route := range blockRoutes(s) {
		before := marker(t, s)
		for _, step := range []struct{ action, body string }{{"block", firstBlock}, {"replace", nextBlock}, {"remove", ""}} {
			id := route.field + step.action
			body := step.body
			route.write(t, id, body, http.StatusOK)
			after := marker(t, s)
			if after == before {
				t.Errorf("%s left changes equal", id)
			}
			route.write(t, id, body, http.StatusOK)
			if marker(t, s) != after {
				t.Errorf("replaying %s changed marker", id)
			}
			before = after
		}
	}
}

func TestReviewedUnblock(t *testing.T) {
	t.Parallel()
	for index, name := range []string{"account", "address"} {
		t.Run(name, func(t *testing.T) {
			s := testServer(openSeeded(t, storetest.Options{Administrator: "root"}, nil))
			route := blockRoutes(s)[index]
			initial := firstBlock
			if route.field == "range" {
				expiry := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
				initial = `{"reason":"first","expires_at":"` + expiry + `"}`
			}
			route.write(t, "block", initial, http.StatusOK)
			old := route.tag(t, "first")
			route.write(t, "replace", nextBlock, http.StatusOK)
			current := route.tag(t, "next")
			if old == current {
				t.Fatal("replacement kept reviewed tag")
			}
			before := marker(t, s)
			refusal := route.write(t, "stale", "", http.StatusPreconditionFailed, old)
			if !strings.Contains(refusal, `"precondition_failed"`) || route.tag(t, "next") != current || marker(t, s) != before {
				t.Fatalf("stale delete changed the block or returned the wrong reason: %s", refusal)
			}
			for _, tags := range [][]string{{""}, {"*"}, {"W/" + current}, {current, current}, {current + "," + old}} {
				route.write(t, "invalid", "", http.StatusBadRequest, tags...)
			}
			receipt := route.write(t, "match", "", http.StatusOK, current)
			route.write(t, "missing", "", http.StatusNotFound, current)
			route.write(t, "absent", "", http.StatusNotFound)
			if route.write(t, "stale", "", http.StatusPreconditionFailed, old) != refusal {
				t.Error("refusal changed on replay after deletion")
			}
			route.write(t, "again", firstBlock, http.StatusOK)
			replacement := route.tag(t, "first")
			if route.write(t, "match", "", http.StatusOK, current) != receipt {
				t.Error("delete receipt changed on replay")
			}
			reused := route.write(t, "match", "", http.StatusUnprocessableEntity, replacement)
			if !strings.Contains(reused, `"transition_id_reused"`) || route.tag(t, "first") != replacement {
				t.Fatalf("key reuse changed the block or returned the wrong reason: %s", reused)
			}
			route.write(t, "match", "", http.StatusUnprocessableEntity)
			route.write(t, "plain", "", http.StatusOK)
			route.write(t, "gone", "", http.StatusNotFound)
		})
	}
}
