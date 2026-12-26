// The traffic summary stays incomplete when the window dropped a request
// that ended inside the asked-for time, even if older requests are still kept.

package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

func TestTrafficIncompleteAfterLateDrop(t *testing.T) {
	s := testServer(openController(t))
	now := time.Now().UTC()
	s.observations.SetStarted(now.Add(-5 * time.Minute))
	late := now.Add(-10 * time.Second)
	s.observations.Record(audit.Event{RequestID: "late", Time: late, Decision: "forwarded", Status: http.StatusOK})
	for i := range s.observations.Window() {
		s.observations.Record(audit.Event{RequestID: fmt.Sprint(i), Time: now.Add(-90 * time.Second), Decision: "forwarded", Status: http.StatusOK})
	}
	reply := httptest.NewRecorder()
	s.handleTraffic(reply, httptest.NewRequest(http.MethodGet, "/admin/traffic?window=60", nil), caller{})
	var answer struct {
		CoversFrom time.Time `json:"covers_from"`
		Complete   bool      `json:"complete"`
	}
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &answer) != nil {
		t.Fatalf("traffic: %d %s", reply.Code, reply.Body)
	}
	if answer.Complete || answer.CoversFrom.Before(late) {
		t.Fatalf("covers from %v, complete %t after dropping a request of %v", answer.CoversFrom, answer.Complete, late)
	}
}
