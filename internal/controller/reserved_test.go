// Draft staging refuses the reserved series label as an API or endpoint ID.

package controller

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// The label of traffic that matched no route stays out of policy IDs, so a
// request series never merges a real API or operation into the unrouted one.
func TestStageCandidateRefusesReservedID(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		mutate func(*policy.Policy)
		field  string
	}{
		{"api", func(p *policy.Policy) { p.APIs[0].ID = policy.Unrouted }, "apis[0].id"},
		{"endpoint", func(p *policy.Policy) { p.Operations[0].ID = policy.Unrouted }, "operations[0].id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{})
			c := e.own(e.controllerConfig())
			candidate := storetest.Policy(false)
			tc.mutate(&candidate)
			document, err := json.Marshal(candidate)
			if err != nil {
				t.Fatal(err)
			}
			record := store.TransitionRecord{
				ID: "reserved-" + tc.name, Kind: "candidate.create", Actor: "admin", Target: "candidate",
				Expected: sql.NullInt64{Int64: 1, Valid: true}, Digest: "reserved-" + tc.name,
			}
			staged, status := c.StageCandidate(t.Context(), record, document)
			if status != http.StatusBadRequest || staged.Reason != policy.CodeInvalidValue || staged.Field != tc.field {
				t.Fatalf("stage %d %+v, want %d %s at %s", status, staged, http.StatusBadRequest, policy.CodeInvalidValue, tc.field)
			}
		})
	}
}
