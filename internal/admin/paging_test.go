// Admin API paging: one limit rule and default, refused empty
// values, exports without a page limit, and a next cursor only when another
// item exists; revocation and withdrawal take no body; advice refuses a
// candidate that is not an ID; the password minimum counts code points.

package admin

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// listed runs handler on a GET of path and returns the answer.
func listed(handler adminHandler, path string) *httptest.ResponseRecorder {
	reply := httptest.NewRecorder()
	handler(reply, httptest.NewRequest(http.MethodGet, path, nil), caller{})
	return reply
}

// pageOf decodes a list answer's item count and next cursor.
func pageOf(t *testing.T, reply *httptest.ResponseRecorder) (int, string) {
	t.Helper()
	var page struct {
		Items []json.RawMessage `json:"items"`
		Next  string            `json:"next"`
	}
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &page) != nil {
		t.Fatalf("list answered %d %s", reply.Code, reply.Body)
	}
	return len(page.Items), page.Next
}

// The actor filter's bound counts characters, so an operating system account
// with a name outside ASCII can be selected.
func TestHistoryActorCountsCharacters(t *testing.T) {
	t.Parallel()
	s := testServer(openController(t))
	for length, want := range map[int]int{policy.MaxIDLength: http.StatusOK, policy.MaxIDLength + 1: http.StatusBadRequest} {
		reply := listed(s.handleHistory, "/admin/history?actor="+url.QueryEscape(strings.Repeat("é", length)))
		if reply.Code != want {
			t.Errorf("an actor of %d characters: %d %s, want %d", length, reply.Code, reply.Body, want)
		}
	}
}

func TestEventsDefaultPageIsFifty(t *testing.T) {
	s := testServer(openController(t))
	for i := range 60 {
		s.observations.Record(audit.Event{RequestID: fmt.Sprint(i), Time: time.Now(), Decision: "forwarded", Status: http.StatusOK})
	}
	if n, next := pageOf(t, listed(s.handleEvents, "/admin/events")); n != 50 || next == "" {
		t.Fatalf("default page: %d items, next %q; want 50 and a cursor", n, next)
	}
}

func TestPagingRefusesEmptyValues(t *testing.T) {
	s := testServer(openController(t))
	for _, c := range []struct {
		handler adminHandler
		path    string
	}{
		{s.handleEvents, "/admin/events?limit="},
		{s.handleEvents, "/admin/events?after="},
		{s.handleHistory, "/admin/history?limit="},
		{s.handleHistory, "/admin/history?after="},
		{s.handleRevisions, "/admin/revisions?limit="},
		{s.handleSecurityLog, "/admin/security-log?limit="},
		{s.handleSecurityLog, "/admin/security-log?after="},
	} {
		if reply := listed(c.handler, c.path); reply.Code != http.StatusBadRequest || !strings.Contains(reply.Body.String(), `"bad_request"`) {
			t.Errorf("%s: %d %s", c.path, reply.Code, reply.Body)
		}
	}
}

func TestSecurityLogLimitForm(t *testing.T) {
	s := testServer(openController(t))
	for path, want := range map[string]int{
		"/admin/security-log?limit=05":             http.StatusBadRequest,
		"/admin/security-log?limit=%2B5":           http.StatusBadRequest,
		"/admin/security-log?format=csv&limit=5":   http.StatusBadRequest,
		"/admin/security-log?format=json&limit=50": http.StatusBadRequest,
		"/admin/security-log?limit=5":              http.StatusOK,
		"/admin/security-log?format=csv":           http.StatusOK,
	} {
		if reply := listed(s.handleSecurityLog, path); reply.Code != want {
			t.Errorf("%s: %d %s; want %d", path, reply.Code, reply.Body, want)
		}
	}
}

// A page that holds the last item carries no cursor, and a shorter page
// names the next one: next means another item exists. One store holds a
// trial (a candidate and an activation), the other a temporary rule and its
// recorded change.
func TestListsGiveNextOnlyBeforeMoreItems(t *testing.T) {
	trial := storetest.Protected()
	trialled := testServer(openSeeded(t, storetest.Options{Provisional: &trial, Deadline: time.Now().Add(time.Hour)}, nil))
	c := openController(t)
	record := store.TransitionRecord{ID: "rule", Kind: "tpo.create", Actor: "admin", Target: "override", Expected: sql.NullInt64{Int64: 1, Valid: true}, Digest: "rule"}
	rule := controller.OverrideRequest{Type: store.OverrideException, Control: store.ControlPermit, Operation: "write-a", Role: new("READER"), ExpiresInSeconds: 60}
	if result, status := c.CreateOverride(t.Context(), record, rule); status != http.StatusOK {
		t.Fatalf("temporary rule: %d %+v", status, result)
	}
	ruled := testServer(c)
	for _, list := range []struct {
		handler adminHandler
		path    string
	}{
		{ruled.handleRevisions, "/admin/revisions"},
		{ruled.handleHistory, "/admin/history"},
		{ruled.handleOverrideHistory, "/admin/overrides/history"},
		{trialled.handleCandidates, "/admin/candidates"},
		{trialled.handleActivations, "/admin/activations"},
	} {
		all, _ := pageOf(t, listed(list.handler, list.path+"?limit=100"))
		if all == 0 {
			t.Fatalf("%s lists nothing, so the check proves nothing", list.path)
		}
		if n, next := pageOf(t, listed(list.handler, fmt.Sprintf("%s?limit=%d", list.path, all))); n != all || next != "" {
			t.Errorf("%s: a page of all %d items answered %d with next %q", list.path, all, n, next)
		}
		if all > 1 {
			if n, next := pageOf(t, listed(list.handler, fmt.Sprintf("%s?limit=%d", list.path, all-1))); n != all-1 || next == "" {
				t.Errorf("%s: a page short of the last item answered %d with next %q", list.path, n, next)
			}
		}
	}
}

// Each refused part of a list query is refused on its own: an unknown name,
// a decision no view has, and a pair that does not parse.
func TestListQueriesRefuseEachFault(t *testing.T) {
	s := testServer(openController(t))
	for _, c := range []struct {
		handler adminHandler
		path    string
	}{
		{s.handleEvents, "/admin/events?bogus=1"},
		{s.handleEvents, "/admin/events?decision=maybe"},
		{s.handleHistory, "/admin/history?order=%zz"},
		{s.handleSecurityLog, "/admin/security-log?format=xml"},
	} {
		if reply := listed(c.handler, c.path); reply.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", c.path, reply.Code, reply.Body)
		}
	}
}

// An export is written in the format asked for, and an empty log's page says
// the search is complete.
func TestSecurityLogFormats(t *testing.T) {
	s := testServer(openController(t))
	for path, want := range map[string]string{
		"/admin/security-log?format=csv":  "text/csv",
		"/admin/security-log?format=json": "application/json",
		"/admin/security-log":             "application/json",
	} {
		if reply := listed(s.handleSecurityLog, path); reply.Code != http.StatusOK || !strings.HasPrefix(reply.Header().Get("Content-Type"), want) {
			t.Errorf("%s: %d %q", path, reply.Code, reply.Header().Get("Content-Type"))
		}
	}
	page := listed(s.handleSecurityLog, "/admin/security-log")
	if !strings.Contains(page.Body.String(), `"complete":true`) || page.Header().Get("Content-Disposition") != "" {
		t.Errorf("an empty log's page: %v %s", page.Header(), page.Body)
	}
	if export := listed(s.handleSecurityLog, "/admin/security-log?format=json"); !strings.HasPrefix(export.Header().Get("Content-Disposition"), "attachment") {
		t.Errorf("a JSON export is not a download: %v", export.Header())
	}
}

func TestRevokeOverrideRefusesBody(t *testing.T) {
	s := testServer(openController(t))
	request := httptest.NewRequest(http.MethodDelete, "/admin/overrides/1", strings.NewReader("{}"))
	request.SetPathValue("id", "1")
	request.Header.Set("Idempotency-Key", "0123456789abcdef0123456789abcdef")
	reply := httptest.NewRecorder()
	s.handleRevokeOverride(reply, request, caller{admin: store.Administrator{Name: "alice"}})
	if reply.Code != http.StatusBadRequest || !strings.Contains(reply.Body.String(), `"bad_request"`) {
		t.Fatalf("revocation with a body: %d %s", reply.Code, reply.Body)
	}
}

func TestWithdrawCandidateRefusesBody(t *testing.T) {
	s := testServer(openController(t))
	request := httptest.NewRequest(http.MethodDelete, "/admin/candidates/1", strings.NewReader("{}"))
	request.SetPathValue("id", "1")
	request.Header.Set("Idempotency-Key", "0123456789abcdef0123456789abcdef")
	reply := httptest.NewRecorder()
	s.handleWithdrawCandidate(reply, request, caller{admin: store.Administrator{Name: "alice"}})
	if reply.Code != http.StatusBadRequest || !strings.Contains(reply.Body.String(), `"bad_request"`) {
		t.Fatalf("withdrawal with a body: %d %s", reply.Code, reply.Body)
	}
}

// An empty or non-canonical candidate is refused, not read as no candidate
// or as another ID.
func TestAdviceRefusesBadCandidate(t *testing.T) {
	s := testServer(openController(t))
	for _, path := range []string{"/admin/advice?candidate=", "/admin/advice?candidate=%2B1", "/admin/advice?candidate=01", "/admin/advice?candidate=0", "/admin/advice?candidate=x"} {
		if reply := listed(s.handleAdvice, path); reply.Code != http.StatusBadRequest || !strings.Contains(reply.Body.String(), `"field":"candidate"`) {
			t.Errorf("%s: %d %s", path, reply.Code, reply.Body)
		}
	}
	for _, path := range []string{"/admin/advice?other=1", "/admin/advice?candidate=1&candidate=2"} {
		if reply := listed(s.handleAdvice, path); reply.Code != http.StatusBadRequest || !strings.Contains(reply.Body.String(), `"field":"query"`) {
			t.Errorf("%s: %d %s", path, reply.Code, reply.Body)
		}
	}
	for _, path := range []string{"/admin/advice?candidate=1", "/admin/advice?candidate=999"} {
		if reply := listed(s.handleAdvice, path); reply.Code != http.StatusNotFound {
			t.Errorf("%s names no stored draft: %d %s", path, reply.Code, reply.Body)
		}
	}
}

func TestPasswordMinimumCountsCodePoints(t *testing.T) {
	for password, want := range map[string]bool{
		strings.Repeat("é", 8):           false, // 16 bytes, 8 code points
		strings.Repeat("é", 15):          true,
		strings.Repeat("é", 128):         true,  // 256 bytes
		strings.Repeat("é", 128) + "a":   false, // 257 bytes
		"correct horse battery staple x": true,
	} {
		if got := passwordProblem(password) == ""; got != want {
			t.Errorf("%d bytes, %d code points: valid %t, want %t", len(password), len([]rune(password)), got, want)
		}
	}
}
