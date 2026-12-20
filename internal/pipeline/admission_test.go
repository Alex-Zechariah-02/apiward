// The admission record through the real handler and audit log.

package pipeline

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// The admission record is written only once AUDIT passed, so it says PASS.
func TestAdmissionRecordsAuditPass(t *testing.T) {
	_, records, _ := exchange(t, setup{ops: []policy.Operation{public("GET", "/a/x")}}, httptest.NewRequest(http.MethodGet, "/a/x", nil))
	if len(records) != 2 || records[0]["kind"] != "request.admitted" {
		t.Fatalf("records %v", records)
	}
	stages, ok := records[0]["stages"].(map[string]any)
	if !ok {
		t.Fatalf("stages type %T, want map[string]any", records[0]["stages"])
	}
	if stages["AUDIT"] != audit.StagePass {
		t.Fatalf("admission AUDIT %v, want PASS", stages["AUDIT"])
	}
}

// The forwarded record keeps the stage results and the policy revision, so
// security-log views of a forwarded request carry them.
func TestForwardedRecordsStagesAndPolicy(t *testing.T) {
	t.Parallel()
	_, records, _ := exchange(t, setup{ops: []policy.Operation{public("GET", "/a/x")}}, httptest.NewRequest(http.MethodGet, "/a/x", nil))
	if len(records) != 2 || records[1]["kind"] != "request.forwarded" {
		t.Fatalf("records %v", records)
	}
	stages, ok := records[1]["stages"].(map[string]any)
	if !ok {
		t.Fatalf("stages type %T, want map[string]any", records[1]["stages"])
	}
	if stages["AUDIT"] != audit.StagePass || stages["JWT"] != audit.StageNotApplicable || stages["RBAC"] != audit.StageNotApplicable {
		t.Fatalf("forwarded stages %v", stages)
	}
	if records[1]["revision"] != float64(1) {
		t.Fatalf("forwarded revision %v, want 1", records[1]["revision"])
	}
}
