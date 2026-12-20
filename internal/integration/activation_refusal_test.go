// Refused activation requests.

package integration

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// Activation is refused before anything is committed when the
// request or the stored candidate is invalid, stale or not eligible; the
// refusal is recorded and enforcement is unchanged.
func TestActivationRefusals(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)

	code, staged, body := e.Stage(harness, e.CpaCandidate(), `"r1"`, "stage-refusals-good")
	if code != http.StatusCreated {
		t.Fatalf("staging: %d %s", code, body)
	}
	good := staged.Candidate
	code, staged, body = e.Stage(harness, e.CpaCandidate(), `"r1"`, "stage-refusals-withdrawn")
	if code != http.StatusCreated {
		t.Fatalf("staging: %d %s", code, body)
	}
	withdrawn := staged.Candidate
	if code, _, _ := e.As(harness, http.MethodDelete, fmt.Sprintf("/admin/candidates/%d", withdrawn.ID), "", "Idempotency-Key", "withdraw-refusals-x"); code != http.StatusOK {
		t.Fatalf("withdrawal: %d", code)
	}

	// An incomplete policy cannot even be staged, so it can never be
	// activated: a body rule without its schema and an operation without its
	// authentication setting.
	incomplete := string(gatewaytest.MustJSON(e.CpaCandidate()))
	for i, tc := range []struct {
		remove string
		field  string
	}{
		{`,"schema":{"type":"object","additionalProperties":true}`, "schema"},
		{`"auth":"required",`, "auth"},
	} {
		document := strings.Replace(incomplete, tc.remove, ``, 1)
		if document == incomplete {
			t.Fatalf("incomplete candidate %d: nothing removed", i)
		}
		if code, _, body := e.Stage(harness, json.RawMessage(document), `"r1"`, fmt.Sprintf("stage-incomplete-%02d", i)); code != http.StatusBadRequest || !strings.Contains(body, tc.field) {
			t.Errorf("incomplete candidate %d: %d %s", i, code, body)
		}
	}

	// Stored candidates that bypassed staging, as a damaged or outdated row
	// would: each is fully recompiled at activation and refused.
	e.Stop()
	crafted := map[string]policy.Policy{}
	duplicateRoute := e.CpaCandidate()
	duplicateRoute.Operations = append(duplicateRoute.Operations, policy.Operation{ID: "read-a-again", API: "b", Method: "GET", Target: "/a/*", Access: "allow", Auth: "none"})
	crafted["DUPLICATE_OPERATION"] = duplicateRoute
	unknownRole := e.CpaCandidate()
	unknownRole.Permits = append(unknownRole.Permits, policy.Permit{Role: "ADMIN", Operation: "read-a"})
	crafted["UNKNOWN_REFERENCE"] = unknownRole
	external := e.CpaCandidate()
	external.Upstreams[2].Dial = "10.0.0.1:80"
	crafted["INVALID_UPSTREAM"] = external
	noAuthentication := e.CpaCandidate()
	noAuthentication.Profile = "routing-only"
	crafted["UNSUPPORTED_FEATURE"] = noAuthentication
	db := gatewaytest.Inspect(t, e.Database)
	ids := map[string]int64{}
	for reason, p := range crafted {
		document := gatewaytest.MustJSON(p)
		ids[reason] = insertCandidate(t, db, []byte(document), store.DocumentChecksum(document))
	}
	// A candidate whose stored document no longer matches its checksum: the
	// checksum is the good candidate's, the document another policy.
	corruptID := insertCandidate(t, db, []byte(gatewaytest.MustJSON(e.ProtectedPolicy())), good.Checksum)
	db.Close()
	e.Start(gatewaytest.Binaries.Plain)
	harness = e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	before := e.Status()

	cases := []struct {
		name      string
		candidate store.CandidateRecord
		seconds   int64
		ifMatch   string
		status    int
		reason    string
		field     string
	}{
		{"unknown candidate", store.CandidateRecord{ID: 999, Checksum: good.Checksum}, 60, `"r1"`, http.StatusNotFound, "NOT_FOUND", ""},
		{"withdrawn candidate", withdrawn, 60, `"r1"`, http.StatusConflict, "CANDIDATE_UNAVAILABLE", ""},
		{"checksum of another document", store.CandidateRecord{ID: good.ID, Checksum: strings.Repeat("0", 64)}, 60, `"r1"`, http.StatusPreconditionFailed, "PRECONDITION_FAILED", "checksum"},
		{"stored document altered", store.CandidateRecord{ID: corruptID, Checksum: good.Checksum}, 60, `"r1"`, http.StatusConflict, "CANDIDATE_INTEGRITY", ""},
		{"stale precondition", good, 60, `"r0"`, http.StatusPreconditionFailed, "PRECONDITION_FAILED", ""},
		{"zero period", good, 0, `"r1"`, http.StatusBadRequest, "INVALID_DEADLINE", "confirm_within_seconds"},
		{"negative period", good, -5, `"r1"`, http.StatusBadRequest, "INVALID_DEADLINE", "confirm_within_seconds"},
		{"period above a day", good, controller.MaxConfirmSeconds + 1, `"r1"`, http.StatusBadRequest, "INVALID_DEADLINE", "confirm_within_seconds"},
		{"period past the duration range", good, 10_000_000_000, `"r1"`, http.StatusBadRequest, "INVALID_DEADLINE", "confirm_within_seconds"},
	}
	for reason, id := range ids {
		cases = append(cases, struct {
			name      string
			candidate store.CandidateRecord
			seconds   int64
			ifMatch   string
			status    int
			reason    string
			field     string
		}{"stored " + reason, store.CandidateRecord{ID: id, Checksum: store.DocumentChecksum(gatewaytest.MustJSON(crafted[reason]))}, 60, `"r1"`, http.StatusBadRequest, reason, ""})
	}
	for i, tc := range cases {
		code, outcome, body := e.Activate(harness, tc.candidate, tc.seconds, tc.ifMatch, fmt.Sprintf("refused-activation-%02d", i))
		if code != tc.status || outcome.Outcome != "rejected" || outcome.Reason != tc.reason || (tc.field != "" && outcome.Field != tc.field) {
			t.Errorf("%s: %d %s, want %d %s", tc.name, code, body, tc.status, tc.reason)
		}
	}
	// Malformed periods are malformed requests.
	for i, period := range []string{`1.5`, `"60"`, `1e30`, `null`} {
		body := fmt.Sprintf(`{"candidate":%d,"checksum":%q,"confirm_within_seconds":%s}`, good.ID, good.Checksum, period)
		code, data, _ := e.As(harness, http.MethodPost, "/admin/provisional", body, "If-Match", `"r1"`, "Idempotency-Key", fmt.Sprintf("malformed-period-%02d", i))
		if period == `null` {
			// null leaves the required integer at zero: refused as out of range.
			if code != http.StatusBadRequest || !strings.Contains(data, "INVALID_DEADLINE") {
				t.Errorf("period %s: %d %s", period, code, data)
			}
			continue
		}
		if code != http.StatusBadRequest || !strings.Contains(data, "bad_request") {
			t.Errorf("period %s: %d %s", period, code, data)
		}
	}
	// Precondition header and identity are required.
	body = string(gatewaytest.MustJSON(map[string]any{"candidate": good.ID, "checksum": good.Checksum, "confirm_within_seconds": 60}))
	if code, _, _ := e.As(harness, http.MethodPost, "/admin/provisional", body, "Idempotency-Key", "no-if-match-activation"); code != http.StatusPreconditionRequired {
		t.Errorf("activation without If-Match: %d", code)
	}
	if code, _, _ := e.As(harness, http.MethodPost, "/admin/provisional", body, "If-Match", `"r1"`); code != http.StatusBadRequest {
		t.Errorf("activation without Idempotency-Key: %d", code)
	}

	// Nothing changed and nothing new was reached.
	if after := e.Status(); after.Generation != before.Generation || after.Provisional != 0 {
		t.Fatalf("refusals changed the status: %+v", after)
	}
	expectEnforced(e, false, before.Generation)
	want := map[string]int{}
	for _, tc := range cases {
		want[tc.reason]++
	}
	// The malformed null period is refused out of range the same way.
	want["INVALID_DEADLINE"]++
	events := e.EventsWhen(func(events []map[string]any) bool {
		return gatewaytest.CountKind(events, "cpa.rejected") >= len(cases)+1
	})
	got := map[string]int{}
	for _, ev := range events {
		if ev["kind"] == "cpa.rejected" {
			reason, ok := ev["reason"].(string)
			if !ok {
				t.Fatalf("cpa.rejected event without a string reason: %v", ev)
			}
			got[reason]++
		}
	}
	for reason, n := range want {
		if got[reason] < n {
			t.Errorf("%d refusal events for %s, want at least %d", got[reason], reason, n)
		}
	}
	if gatewaytest.CountKind(events, "cpa.activated") != 0 {
		t.Fatal("a refused activation recorded an activation")
	}

	// A candidate prepared on an older confirmed revision is stale once the
	// confirmed base has moved on.
	confirmPolicy(e, harness, e.ProtectedPolicy(), 1, "refusals-new-base")
	if code, outcome, body := e.Activate(harness, good, 60, `"r2"`, "stale-candidate-activation"); code != http.StatusConflict || outcome.Reason != "CANDIDATE_STALE" {
		t.Fatalf("stale candidate: %d %s", code, body)
	}
	e.Stop()
	if list := storedActivations(t, e.Database); len(list) != 1 || list[0].Disposition != store.DispositionConfirmed {
		t.Fatalf("refusals changed the one intentionally confirmed activation: %+v", list)
	}
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT COUNT(*) FROM transition WHERE kind = 'cpa.activate' AND outcome = 'rejected'`); n < len(cases)+1 {
		t.Fatalf("%d recorded activation refusals", n)
	}
}

// insertCandidate stores a validated candidate row as given, bypassing
// staging, so a test can store a document staging would refuse.
func insertCandidate(t *testing.T, db *sql.DB, document []byte, checksum string) int64 {
	t.Helper()
	result, err := db.Exec(`INSERT INTO candidate (parent, document, checksum, deny_all, status, actor, created_at) VALUES (1, ?, ?, 0, 'validated', 'x', 0)`, document, checksum)
	if err != nil {
		t.Fatal(err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}
