// Candidate receipts that survive a failed or empty re-read of the committed
// candidate: the answer keeps the receipt's ID and a retry adds nothing.

package integration

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// A committed stage whose metadata read fails or finds nothing is answered as
// saved, with its receipt and a null candidate. An identical retry never
// creates another candidate.
func TestCandidateReceiptSurvivesMetadataReadFailure(t *testing.T) {
	t.Parallel()
	for _, point := range []string{"candidate-read-unavailable", "candidate-read-missing"} {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			stageThroughReadFault(t, point)
		})
	}
}

// stageThroughReadFault stages twice under the read fault point, then once
// more on a plain binary, and checks that one candidate and receipt result.
func stageThroughReadFault(t *testing.T, point string) {
	e := gatewaytest.NewEnv(t)
	policy := e.ProtectedPolicy()
	gatewaytest.Seed(t, e.Database, policy, gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Fault, "GATEWAY_FAULT="+point)
	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	before := e.Status()
	var receipt controller.Outcome
	for range 2 {
		code, saved, answer := e.Stage(admin, policy, `"r1"`, "candidate-metadata-failure")
		receipt = saved.Receipt
		var reply struct {
			Candidate json.RawMessage `json:"candidate"`
		}
		if err := json.Unmarshal([]byte(answer), &reply); err != nil || string(reply.Candidate) != "null" {
			t.Fatalf("committed stage with unreadable metadata: candidate %s, want null: %s", reply.Candidate, answer)
		}
		if code != http.StatusCreated || receipt.Outcome != "committed" || receipt.Candidate != 1 ||
			receipt.Transition != "admin:"+gatewaytest.HarnessAdmin+":candidate-metadata-failure" {
			t.Fatalf("committed stage with unreadable metadata: %d %s", code, answer)
		}
	}
	if after := e.Status(); after.Generation != before.Generation || after.Confirmed != before.Confirmed {
		t.Fatal("staging changed enforced authority")
	}
	e.AssertReceipts(0, 0, 0)
	e.Stop()
	if gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM candidate`) != 1 ||
		gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE kind = 'candidate.create' AND outcome = 'committed' AND audited_at IS NOT NULL`) != 1 {
		t.Fatal("candidate or audited transition was lost or duplicated")
	}
	e.Start(gatewaytest.Binaries.Plain)
	admin = e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	code, replayed, answer := e.Stage(admin, policy, `"r1"`, "candidate-metadata-failure")
	if code != http.StatusCreated || replayed.Receipt.Candidate != receipt.Candidate ||
		replayed.Receipt.Transition != receipt.Transition || replayed.Candidate.ID != receipt.Candidate || replayed.Candidate.Status != "validated" {
		t.Fatalf("retry after metadata reads recover: %d %s", code, answer)
	}
	if len(candidatePage(e, admin)) != 1 {
		t.Fatal("retry created another candidate")
	}
}
