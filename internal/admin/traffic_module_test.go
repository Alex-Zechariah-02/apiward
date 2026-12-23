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
	refused := func(id, subject string, modules map[string]string) {
		s.observations.Record(audit.Event{RequestID: id, Time: now, Decision: "rejected", Status: http.StatusTooManyRequests, Error: "overloaded", Subject: subject, Modules: modules})
	}
	refused("gateway-1", "cust-001", nil)
	refused("gateway-2", "cust-001", map[string]string{"quota": audit.StagePass})
	refused("failed", "cust-001", map[string]string{"quota": audit.StageFail})
	refused("module-1", "cust-002", map[string]string{"quota": audit.StageReject})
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
	if want := []row{{"overloaded", "", 3}, {"overloaded", "quota", 1}}; !slices.Equal(answer.Reasons, want) {
		t.Errorf("refusal reasons %v, want %v", answer.Reasons, want)
	}
	modules := map[string]string{}
	for _, entry := range answer.Top {
		modules[entry.ID] = entry.Latest + " " + entry.Module
	}
	if modules["cust-001"] != "overloaded " || modules["cust-002"] != "overloaded quota" {
		t.Errorf("most refused %v, want the module only for cust-002", modules)
	}
}
