// The live request list's ref filter.

package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

// Request references are recorded in lower case, so a ref filter matches in
// any letter case; a different ref lists nothing.
func TestEventsRefFilterIgnoresCase(t *testing.T) {
	t.Parallel()
	s := testServer(openController(t))
	s.observations.Record(audit.Event{RequestID: "req-1", Time: time.Now(), Decision: "forwarded", Status: http.StatusOK})
	refs := func(ref string) []string {
		reply := httptest.NewRecorder()
		s.handleEvents(reply, httptest.NewRequest(http.MethodGet, "/admin/events?ref="+ref, nil), caller{})
		var page struct {
			Items []struct {
				RequestID string `json:"request_id"`
			} `json:"items"`
		}
		if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &page) != nil {
			t.Fatalf("ref=%s: %d %s", ref, reply.Code, reply.Body)
		}
		ids := make([]string, len(page.Items))
		for i, item := range page.Items {
			ids[i] = item.RequestID
		}
		return ids
	}
	if got := refs(strings.ToUpper("req-1")); len(got) != 1 || got[0] != "req-1" {
		t.Errorf("the ref in upper case: %v", got)
	}
	if got := refs("req-2"); len(got) != 0 {
		t.Errorf("a ref nothing has: %v", got)
	}
}
