// Candidate list, detail and staging representation tests.

package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

func TestCandidateRepliesOmitActive(t *testing.T) {
	t.Parallel()
	s := testServer(openController(t))
	policyJSON, err := json.Marshal(storetest.Protected())
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]json.RawMessage{"policy": policyJSON})
	if err != nil {
		t.Fatal(err)
	}
	who := caller{admin: store.Administrator{Name: "root", Permissions: store.PermAll}}

	stageReq := httptest.NewRequest(http.MethodPost, "/admin/candidates", bytes.NewReader(payload))
	stageReq.Header.Set("Content-Type", "application/json")
	stageReq.Header.Set("If-Match", `"r1"`)
	stageReq.Header.Set("Idempotency-Key", "stage-omit-active")
	stageReply := httptest.NewRecorder()
	s.handlePostCandidate(stageReply, stageReq, who)
	if stageReply.Code != http.StatusCreated {
		t.Fatalf("staging: %d %s", stageReply.Code, stageReply.Body)
	}
	var staged struct {
		Candidate map[string]any `json:"candidate"`
	}
	if err := json.Unmarshal(stageReply.Body.Bytes(), &staged); err != nil {
		t.Fatal(err)
	}
	if _, found := staged.Candidate["active"]; found {
		t.Errorf("staging candidate reply carries active: %s", stageReply.Body)
	}

	listReply := listed(s.handleCandidates, "/admin/candidates")
	if listReply.Code != http.StatusOK {
		t.Fatalf("list: %d %s", listReply.Code, listReply.Body)
	}
	var listedPage struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(listReply.Body.Bytes(), &listedPage); err != nil {
		t.Fatal(err)
	}
	if len(listedPage.Items) != 1 {
		t.Fatalf("list items = %d, want 1", len(listedPage.Items))
	}
	if _, found := listedPage.Items[0]["active"]; found {
		t.Errorf("list candidate reply carries active: %s", listReply.Body)
	}

	detailReq := httptest.NewRequest(http.MethodGet, "/admin/candidates/1", nil)
	detailReq.SetPathValue("id", "1")
	detailReply := httptest.NewRecorder()
	s.handleCandidate(detailReply, detailReq, who)
	if detailReply.Code != http.StatusOK {
		t.Fatalf("detail: %d %s", detailReply.Code, detailReply.Body)
	}
	var detail map[string]any
	if err := json.Unmarshal(detailReply.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if _, found := detail["active"]; found {
		t.Errorf("detail candidate reply carries active: %s", detailReply.Body)
	}
}
