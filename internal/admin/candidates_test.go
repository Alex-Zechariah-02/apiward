// Candidate representation, staging, provisional and impact endpoint tests.

package admin

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/issuertest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
	"github.com/Alex-Zechariah-02/apiward/module"
)

type passingModule struct{}

func (passingModule) Info() module.Info {
	return module.Info{ID: "passing", Phase: module.Validate}
}

func (passingModule) Compile(module.Operation, json.RawMessage) (module.Check, error) {
	return nil, nil
}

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

func TestCandidateViewMembers(t *testing.T) {
	t.Parallel()
	members := func(v candidateView) []string {
		encoded, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatal(err)
		}
		return slices.Sorted(maps.Keys(decoded))
	}
	document := json.RawMessage(`{"version":"r3"}`)
	full := members(view(store.CandidateRecord{
		ID:        7,
		Parent:    4,
		Checksum:  "9f86d081",
		DenyAll:   true,
		Status:    store.CandidateValidated,
		Actor:     "root",
		CreatedAt: time.Unix(1782000000, 0),
		Document:  []byte(document),
	}, document))
	if want := []string{"actor", "checksum", "created_at", "deny_all", "document", "id", "parent", "status"}; !slices.Equal(full, want) {
		t.Errorf("full reply members = %v, want %v", full, want)
	}
	sparse := members(view(store.CandidateRecord{
		ID:        9,
		Checksum:  "8843d7f9",
		DenyAll:   true,
		Status:    store.CandidateValidated,
		Actor:     "root",
		CreatedAt: time.Unix(1782000100, 0),
	}, nil))
	if want := []string{"actor", "checksum", "created_at", "deny_all", "id", "status"}; !slices.Equal(sparse, want) {
		t.Errorf("sparse reply members = %v, want %v", sparse, want)
	}
}

func TestProvisionalAndImpactWithModules(t *testing.T) {
	t.Parallel()
	reg, err := module.NewRegistry(passingModule{})
	if err != nil {
		t.Fatal(err)
	}
	settings := map[string]json.RawMessage{"passing": json.RawMessage(`{"maxItems":1}`)}
	base := storetest.Protected()
	base.Operations[0].Modules = settings
	trial := storetest.Protected()
	trial.Operations[0].Modules = settings
	candidate := storetest.Protected()
	candidate.Operations[0].Modules = settings
	candidate.APIs[0].CORS = &policy.CORS{Origins: []string{"https://shop.example.com"}, Methods: []string{http.MethodGet}}

	dir := t.TempDir()
	key := filepath.Join(dir, "issuer.pem")
	if err := os.WriteFile(key, issuer.PublicPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(dir, "gateway.db")
	storetest.Seed(t, database, base, storetest.Options{Provisional: &trial, Deadline: time.Now().Add(time.Hour)})
	c, err := controller.Prepare(controller.Config{
		Database: database, AuditLog: filepath.Join(dir, "audit.log"), AdminListen: "127.0.0.1:1",
		JWT: pipeline.TrustConfig{Issuer: issuertest.Name, Audience: issuertest.Audience,
			Keys: []pipeline.VerificationKey{{Kid: issuertest.KeyID, PublicKeyFile: key}}},
		Modules: reg,
	}, slog.New(slog.DiscardHandler))
	if err == nil {
		err = c.Open()
	}
	if err != nil {
		t.Fatalf("opening the controller: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Stop(); err != nil {
			t.Errorf("stopping the controller: %v", err)
		}
	})
	s := New(Deps{Control: c, Modules: reg, Limiter: pipeline.NewLimiter(policy.DefaultRateCounters), Logger: slog.New(slog.DiscardHandler)})

	policyJSON, err := json.Marshal(candidate)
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
	stageReq.Header.Set("Idempotency-Key", "stage-module-candidate")
	stageReply := httptest.NewRecorder()
	s.handlePostCandidate(stageReply, stageReq, who)
	if stageReply.Code != http.StatusCreated {
		t.Fatalf("staging: %d %s; controller state %s", stageReply.Code, stageReply.Body, c.State())
	}
	var staged struct {
		Receipt struct {
			Candidate int64 `json:"candidate"`
		} `json:"receipt"`
	}
	if err := json.Unmarshal(stageReply.Body.Bytes(), &staged); err != nil {
		t.Fatal(err)
	}
	if staged.Receipt.Candidate == 0 {
		t.Fatalf("staging receipt has no candidate: %s", stageReply.Body)
	}

	provisionalReply := httptest.NewRecorder()
	s.handleProvisional(provisionalReply, httptest.NewRequest(http.MethodGet, "/admin/provisional", nil), who)
	if provisionalReply.Code != http.StatusOK {
		t.Errorf("provisional: %d %s", provisionalReply.Code, provisionalReply.Body)
	}

	// An event does not keep what a preflight asked about.
	preflight := audit.Event{RequestID: "preflight", Time: time.Now(), Method: http.MethodOptions, Path: "/a/1", Decision: audit.DecisionReject, Error: compile.CodeRateLimited.String()}
	preflight.SetPreflight(true)
	preflight.Stages[audit.StageCanonical] = audit.StagePass
	s.observations.Record(preflight)
	id := strconv.FormatInt(staged.Receipt.Candidate, 10)
	impactReq := httptest.NewRequest(http.MethodPost, "/admin/candidates/"+id+"/impact", nil)
	impactReq.SetPathValue("id", id)
	impactReply := httptest.NewRecorder()
	s.handleImpact(impactReply, impactReq, who)
	if impactReply.Code != http.StatusOK {
		t.Errorf("impact: %d %s", impactReply.Code, impactReply.Body)
	}
	var impact struct {
		Window struct {
			Requests, Previewed int
			IdentityUnknown     int `json:"identity_unknown"`
			RequestUnknown      int `json:"request_unknown"`
		} `json:"window"`
		NotPreviewed []string `json:"not_previewed"`
	}
	if err := json.Unmarshal(impactReply.Body.Bytes(), &impact); err != nil {
		t.Fatal(err)
	}
	if w := impact.Window; w.Requests != 1 || w.Previewed != 0 || w.IdentityUnknown != 0 || w.RequestUnknown != 1 ||
		!slices.Equal(impact.NotPreviewed, []string{"rate", "body", "unrecorded_request"}) {
		t.Errorf("impact of a preflight: %s", impactReply.Body)
	}
}
