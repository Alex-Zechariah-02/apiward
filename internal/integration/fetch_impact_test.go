// Fetch impact estimates.

package integration

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/issuertest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func TestFetchImpactOfNewRole(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	p := e.ProtectedPolicy()
	gatewaytest.Seed(t, e.Database, p, gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	token := gatewaytest.Issuer.Token(t, issuertest.Changed(issuertest.ValidClaims("alien-account"), map[string]any{"roles": []string{"ALIEN"}}))
	if code, _ := e.Get("/a/new-role", "Authorization", "Bearer "+token); code != http.StatusForbidden {
		t.Fatalf("unknown role: %d", code)
	}
	p.Roles = append(p.Roles, policy.Role{ID: "ALIEN"})
	p.Permits = append(p.Permits, policy.Permit{Role: "ALIEN", Operation: "read-a"})
	code, staged, body := e.Stage(admin, p, `"r1"`, "impact-new-role-candidate")
	if code != http.StatusCreated {
		t.Fatalf("stage: %d %s", code, body)
	}
	code, body, _ = e.As(admin, "POST", fmt.Sprintf("/admin/candidates/%d/impact", staged.Candidate.ID), "")
	var impact struct {
		Flips []struct {
			Before, After string
			Count         int
			Roles         []string
		} `json:"flips"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(body), &impact) != nil || len(impact.Flips) != 1 || impact.Flips[0].Before != "refused" || impact.Flips[0].After != "allowed" || impact.Flips[0].Count != 1 || !reflect.DeepEqual(impact.Flips[0].Roles, []string{"ALIEN"}) {
		t.Fatalf("new role impact: %d %s", code, body)
	}
	e.AssertReceipts(0, 0, 0)
}

func TestFetchImpact(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	p := e.ProtectedPolicy()
	gatewaytest.Seed(t, e.Database, p, gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	for range 3 {
		e.Get("/a/impact", "Authorization", "Bearer "+gatewaytest.Issuer.TokenFor(t, "alice"))
	}
	gatewaytest.Operation(&p, "read-a").Access = "deny"
	stageCode, candidate, stageBody := e.Stage(admin, p, `"r1"`, "fetch-impact-candidate")
	if stageCode != http.StatusCreated {
		t.Fatalf("stage: %d %s", stageCode, stageBody)
	}
	before := e.Status()
	code, body, _ := e.As(admin, "POST", fmt.Sprintf("/admin/candidates/%d/impact", candidate.Candidate.ID), "")
	var impact struct {
		Window struct {
			Requests        int `json:"requests"`
			Previewed       int `json:"previewed"`
			IdentityUnknown int `json:"identity_unknown"`
		} `json:"window"`
		Flips []struct {
			Before, After, AfterCode string
			Count                    int
		} `json:"flips"`
		NotPreviewed []string `json:"not_previewed"`
	}
	if code != http.StatusOK {
		t.Fatalf("impact: %d %s", code, body)
	}
	if err := json.Unmarshal([]byte(body), &impact); err != nil || impact.Window.Requests != 3 || impact.Window.Previewed != 3 || impact.Window.IdentityUnknown != 0 || len(impact.Flips) != 1 || impact.Flips[0].Before != "allowed" || impact.Flips[0].After != "refused" || impact.Flips[0].Count != 3 || !reflect.DeepEqual(impact.NotPreviewed, []string{"rate", "body"}) {
		t.Fatalf("impact: %s (%v)", body, err)
	}
	if after := e.Status(); after.Generation != before.Generation || after.Revision != before.Revision {
		t.Fatal("preview changed authority")
	}
	for _, tc := range []struct {
		path string
		want int
	}{{"/admin/candidates/99999/impact", http.StatusNotFound}, {"/admin/candidates/no/impact", http.StatusNotFound}} {
		if code, _, _ := e.As(admin, "POST", tc.path, ""); code != tc.want {
			t.Errorf("%s: %d", tc.path, code)
		}
	}
}
