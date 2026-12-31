// How an impact preview counts the requests that it cannot replay, and that previews
// run one after another.

package admin

import (
	"bytes"
	"context"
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

// stageCandidate stores candidate as the first one of s.
func stageCandidate(t *testing.T, s *Server, who caller, candidate policy.Policy) {
	t.Helper()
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
}

// freeAtWrite is an answer that must begin only after the preview gave up its place, so
// that a slow reader holds up no other preview.
type freeAtWrite struct {
	*httptest.ResponseRecorder
	previews chan struct{}
	held     bool
}

func (f *freeAtWrite) Write(p []byte) (int, error) {
	f.held = f.held || len(f.previews) != 0
	return f.ResponseRecorder.Write(p)
}

// A preview copies the whole window, so many at once would take the memory and the
// processors from the requests that the gateway serves.
func TestImpactPreviewsRunOneByOne(t *testing.T) {
	t.Parallel()
	s := testServer(openController(t))
	who := caller{admin: store.Administrator{Name: "root", Permissions: store.PermAll}}
	stageCandidate(t, s, who, storetest.Protected())
	ask := func(ctx context.Context, id string) *freeAtWrite {
		request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/admin/candidates/"+id+"/impact", nil)
		request.SetPathValue("id", id)
		reply := &freeAtWrite{ResponseRecorder: httptest.NewRecorder(), previews: s.previews}
		s.handleImpact(reply, request, who)
		return reply
	}
	s.previews <- struct{}{}
	// Long enough for a preview of this empty window, which would answer.
	short, leave := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer leave()
	if reply := ask(short, "1"); reply.Body.Len() != 0 {
		t.Errorf("a second preview ran beside the first: %s", reply.Body)
	}
	<-s.previews
	long, end := context.WithTimeout(t.Context(), 10*time.Second)
	defer end()
	if reply := ask(long, "99"); reply.Code != http.StatusNotFound {
		t.Errorf("unknown candidate: %d %s", reply.Code, reply.Body)
	}
	if reply := ask(long, "1"); reply.Body.Len() == 0 || reply.Code != http.StatusOK || reply.held {
		t.Errorf("preview after the others: %d %s, place held while answering: %t", reply.Code, reply.Body, reply.held)
	}
}

// Every request has one count. One with both gaps (its sign-in was never
// checked, and the candidate asks for a host) is a request_unknown.
func TestImpactCountsEachRequestOnce(t *testing.T) {
	t.Parallel()
	s := testServer(openController(t))
	who := caller{admin: store.Administrator{Name: "root", Permissions: store.PermAll}}
	candidate := storetest.Protected()
	candidate.SchemaVersion = policy.LatestSchemaVersion
	candidate.Operations[0].When = &policy.When{Hosts: []string{"tenant.example"}}
	stageCandidate(t, s, who, candidate)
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
