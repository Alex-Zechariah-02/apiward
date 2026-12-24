// How an impact preview counts the requests that it cannot replay.

package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// Every request has one count. One with both gaps (its sign-in was never
// checked, and the candidate asks for a host) is a request_unknown.
func TestImpactCountsEachRequestOnce(t *testing.T) {
	t.Parallel()
	s := testServer(openController(t))
	who := caller{admin: store.Administrator{Name: "root", Permissions: store.PermAll}}
	candidate := storetest.Protected()
	candidate.SchemaVersion = policy.LatestSchemaVersion
	candidate.Operations[0].When = &policy.When{Hosts: []string{"tenant.example"}}
	payload, err := json.Marshal(map[string]policy.Policy{"policy": candidate})
	if err != nil {
		t.Fatal(err)
	}
	stage := httptest.NewRequest(http.MethodPost, "/admin/candidates", bytes.NewReader(payload))
	stage.Header.Set("Content-Type", "application/json")
	stage.Header.Set("If-Match", `"r1"`)
	stage.Header.Set("Idempotency-Key", "stage-host-candidate")
	staged := httptest.NewRecorder()
	s.handlePostCandidate(staged, stage, who)
	if staged.Code != http.StatusCreated {
		t.Fatalf("staging: %d %s", staged.Code, staged.Body)
	}
	for name, path := range map[string]string{"both gaps": "/a/1", "sign-in only": "/b/1", "no such path": "/none"} {
		event := audit.Event{RequestID: name, Time: time.Now(), Method: http.MethodGet, Path: path, Decision: audit.DecisionReject}
		event.Stages[audit.StageCanonical] = audit.StagePass
		s.observations.Record(event)
	}
	request := httptest.NewRequest(http.MethodPost, "/admin/candidates/1/impact", nil)
	request.SetPathValue("id", "1")
	reply := httptest.NewRecorder()
	s.handleImpact(reply, request, who)
	var impact struct {
		Window struct {
			Requests, Previewed int
			IdentityUnknown     int `json:"identity_unknown"`
			RequestUnknown      int `json:"request_unknown"`
		} `json:"window"`
		NotPreviewed []string `json:"not_previewed"`
	}
	if err := json.Unmarshal(reply.Body.Bytes(), &impact); err != nil || reply.Code != http.StatusOK {
		t.Fatalf("impact: %d %s (%v)", reply.Code, reply.Body, err)
	}
	if w := impact.Window; w.Requests != 3 || w.Previewed != 1 || w.IdentityUnknown != 1 || w.RequestUnknown != 1 ||
		!slices.Equal(impact.NotPreviewed, unpreviewed()) {
		t.Errorf("impact: %s, want one request of each count and every gap named", reply.Body)
	}
}
