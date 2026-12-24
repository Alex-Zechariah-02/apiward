// The traffic answer keeps a refusal by an extension module apart from the
// gateway's own refusal with the same code, and names the module.

package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

func TestTrafficNamesTheRefusingModule(t *testing.T) {
	s := testServer(openController(t))
	now := time.Now().UTC()
	refused := func(id, subject string, modules map[string]string, status int, text string) {
		s.observations.Record(audit.Event{RequestID: id, Time: now, Decision: audit.DecisionReject, Status: status, Error: text, Subject: subject, Modules: modules})
	}
	refused("gateway-1", "cust-001", nil, http.StatusTooManyRequests, "overloaded")
	refused("gateway-2", "cust-001", map[string]string{"quota": audit.StagePass}, http.StatusTooManyRequests, "overloaded")
	refused("failed", "cust-001", map[string]string{"quota": audit.StageFail}, http.StatusServiceUnavailable, "module quota: the phase ran out of time")
	refused("module-1", "cust-002", map[string]string{"quota": audit.StageReject}, http.StatusTooManyRequests, "overloaded")
	reply := httptest.NewRecorder()
	s.handleTraffic(reply, httptest.NewRequest(http.MethodGet, "/admin/traffic?window=60", nil), caller{})
	type row struct {
		Code, Module string
		Count        int
	}
	var answer struct {
		Reasons []row `json:"refusal_reasons"`
		Top     []struct {
			ID     string
			Latest string `json:"latest_code"`
			Module string
		} `json:"top_refused"`
	}
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &answer) != nil {
		t.Fatalf("traffic: %d %s", reply.Code, reply.Body)
	}
	if want := []row{{"gateway_unavailable", "", 1}, {"overloaded", "", 2}, {"overloaded", "quota", 1}}; !slices.Equal(answer.Reasons, want) {
		t.Errorf("refusal reasons %v, want %v", answer.Reasons, want)
	}
	modules := map[string]string{}
	for _, entry := range answer.Top {
		modules[entry.ID] = entry.Latest + " " + entry.Module
	}
	if modules["cust-001"] != "gateway_unavailable " || modules["cust-002"] != "overloaded quota" {
		t.Errorf("most refused %v, want the module only for cust-002", modules)
	}
}

func TestTrafficTakesTheLatestRefusal(t *testing.T) {
	t.Parallel()
	s := testServer(openController(t))
	now := time.Now().UTC()
	refused := func(id, code string, at time.Time, modules map[string]string) {
		s.observations.Record(audit.Event{RequestID: id, Time: at, Decision: audit.DecisionReject, Status: http.StatusTooManyRequests, Error: code, Subject: "cust-003", Modules: modules})
	}
	refused("first", "rate_limited", now, nil)
	refused("earlier", "overloaded", now.Add(-time.Second), map[string]string{"quota": audit.StageReject})
	reply := httptest.NewRecorder()
	s.handleTraffic(reply, httptest.NewRequest(http.MethodGet, "/admin/traffic?window=60", nil), caller{})
	var answer struct {
		Top []struct {
			ID      string
			Refused int
			Latest  string `json:"latest_code"`
			Module  string
		} `json:"top_refused"`
	}
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &answer) != nil {
		t.Fatalf("traffic: %d %s", reply.Code, reply.Body)
	}
	if len(answer.Top) != 1 || answer.Top[0].ID != "cust-003" || answer.Top[0].Refused != 2 || answer.Top[0].Latest != "rate_limited" || answer.Top[0].Module != "" {
		t.Errorf("top refused %+v, want cust-003 with latest_code rate_limited, no module and 2 refusals", answer.Top)
	}
}
