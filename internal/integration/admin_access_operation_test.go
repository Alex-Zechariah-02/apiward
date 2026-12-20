// Access check for a chosen endpoint: the answer is for that endpoint only,
// with another reached endpoint and an unknown endpoint refused.

package integration

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// The access checker answers for the endpoint the administrator chose: it
// refuses a path that reaches another endpoint and an endpoint the draft
// does not declare.
func TestAccessCheckAnswersForTheChosenEndpoint(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)

	draft := e.ProtectedPolicy()
	draft.Operations = append(draft.Operations,
		policy.Operation{ID: "exact-a", API: "a", Method: "GET", Target: "/a/example", Access: "allow", Auth: "none"},
	)
	code, staged, body := e.Stage(admin, draft, `"r1"`, "access-check-operation-stage")
	if code != http.StatusCreated {
		t.Fatalf("stage: %d %s", code, body)
	}
	ask := func(path, operation string) (int, string) {
		t.Helper()
		question := fmt.Sprintf(`{"method":"GET","path":"%s","operation":"%s","candidate":%d}`, path, operation, staged.Candidate.ID)
		code, data, _ := e.As(admin, http.MethodPost, "/admin/access-check", question, "Content-Type", "application/json")
		return code, data
	}
	type refusal struct {
		Error   string  `json:"error"`
		Field   string  `json:"field"`
		Reached *string `json:"reached"`
	}

	code, data := ask("/a/example", "read-a")
	var mismatch refusal
	err := json.Unmarshal([]byte(data), &mismatch)
	if code != http.StatusBadRequest || err != nil || mismatch.Error != "bad_request" || mismatch.Field != "path" || mismatch.Reached == nil || *mismatch.Reached != "exact-a" {
		t.Errorf("path reaching exact-a: %d %s", code, data)
	}

	code, data = ask("/a/other", "read-a")
	var answer struct {
		Operation *string `json:"operation"`
	}
	err = json.Unmarshal([]byte(data), &answer)
	if code != http.StatusOK || err != nil || answer.Operation == nil || *answer.Operation != "read-a" {
		t.Errorf("path reaching read-a: %d %s", code, data)
	}

	code, data = ask("/a/other", "no-such")
	var unknown refusal
	err = json.Unmarshal([]byte(data), &unknown)
	if code != http.StatusBadRequest || err != nil || unknown.Error != "bad_request" || unknown.Field != "operation" {
		t.Errorf("unknown endpoint: %d %s", code, data)
	}
}
