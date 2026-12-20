// Admin API answers name exactly the contract's keys: a store record's field
// reaches a client only when the answer type carries it.

package admin

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// checkKeys requires object's sorted member names to equal the wanted list.
func checkKeys(t *testing.T, where string, object map[string]json.RawMessage, want []string) {
	t.Helper()
	got := make([]string, 0, len(object))
	for key := range object {
		got = append(got, key)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("%s: keys %v, want %v", where, got, want)
	}
}

func TestAnswersHaveExactKeys(t *testing.T) {
	t.Parallel()
	s := testServer(openSeeded(t, storetest.Options{Administrator: "root"}, nil))
	for _, route := range blockRoutes(s) {
		want := []string{"blocked_at", "blocked_by", "etag", "reason", "subject"}
		if route.field == "range" {
			want = []string{"blocked_at", "blocked_by", "etag", "expires_at", "range", "reason"}
		}
		route.write(t, route.field+"keys", firstBlock, http.StatusOK)
		reply := listed(route.list, route.path)
		var page struct {
			Items []map[string]json.RawMessage `json:"items"`
		}
		if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &page) != nil {
			t.Fatalf("%s: %d %s", route.path, reply.Code, reply.Body)
		}
		if len(page.Items) != 1 {
			t.Fatalf("%s answered %d items, want the one blocked entry", route.path, len(page.Items))
		}
		checkKeys(t, route.path, page.Items[0], want)
	}

	c := openController(t)
	ruled := testServer(c)
	record := store.TransitionRecord{ID: "rule", Kind: store.KindCreate, Actor: "admin", Target: "override", Expected: sql.NullInt64{Int64: 1, Valid: true}, Digest: "rule"}
	rule := controller.OverrideRequest{Type: store.OverrideException, Control: store.ControlPermit, Operation: "write-a", Role: new("READER"), ExpiresInSeconds: 60}
	result, status := c.CreateOverride(t.Context(), record, rule)
	if status != http.StatusOK {
		t.Fatalf("temporary rule: %d %+v", status, result)
	}
	ruleKeys := []string{"actor", "base_revision", "control", "created_at", "creation", "expires_at", "id", "operation", "role", "status", "target", "type"}

	history := listed(ruled.handleOverrideHistory, "/admin/overrides/history")
	var page struct {
		Items []map[string]json.RawMessage `json:"items"`
	}
	if history.Code != http.StatusOK || json.Unmarshal(history.Body.Bytes(), &page) != nil || len(page.Items) != 1 {
		t.Fatalf("history: %d %s", history.Code, history.Body)
	}
	checkKeys(t, "history item", page.Items[0], ruleKeys)

	id := strconv.FormatInt(result.Override, 10)
	request := httptest.NewRequest(http.MethodGet, "/admin/overrides/"+id, nil)
	request.SetPathValue("id", id)
	detail := httptest.NewRecorder()
	ruled.handleOverride(detail, request, caller{})
	var item map[string]json.RawMessage
	if detail.Code != http.StatusOK || json.Unmarshal(detail.Body.Bytes(), &item) != nil {
		t.Fatalf("override %s: %d %s", id, detail.Code, detail.Body)
	}
	checkKeys(t, "override "+id, item, ruleKeys)
	var view overrideView
	if err := json.Unmarshal(detail.Body.Bytes(), &view); err != nil {
		t.Fatalf("override %s did not decode through the answer type: %v", id, err)
	}
	if view.ID != result.Override || view.Status != store.OverrideActive || view.Role != "READER" || view.Creation != record.ID {
		t.Errorf("override %s fields: %+v", id, view)
	}
}
