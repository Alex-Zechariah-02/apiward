// Role changes, refusals and crashes.

package integration

import (
	"bufio"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// A role removal published while a request is in flight does not change that
// request: it completes under the generation it captured, with that
// generation's roles. Every later request uses the new generation. The held
// request is paused right after capture, before authentication and
// authorisation run, so both run after the new generation is published.
func TestRoleChangeAppliesToNewRequestsOnly(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	holdFile, release := filepath.Join(e.Dir, "hold"), filepath.Join(e.Dir, "release")
	e.Start(gatewaytest.Binaries.Fault, "GATEWAY_HOLD_PATH=/a/item", "GATEWAY_HOLD_FILE="+holdFile, "GATEWAY_HOLD_RELEASE="+release)
	first := e.Status().Generation
	aliceToken, bobToken := gatewaytest.Issuer.TokenFor(t, "alice"), gatewaytest.Issuer.TokenFor(t, "bob")

	conn, captured := holdRequest(t, e, holdFile, aliceToken)
	defer conn.Close()
	if captured != first {
		t.Fatalf("captured %s, want %s", captured, first)
	}

	// The next generation removes alice's role and grants READER the write.
	next := withoutRole(e.ProtectedPolicy(), "WRITER")
	next.Permits = append(next.Permits, policy.Permit{Role: "READER", Operation: "write-a"})
	outcome, code := e.Publish(controller.Change{ID: "remove-writer", Expected: 1, Policy: gatewaytest.MustJSON(next)})
	if code != http.StatusOK {
		t.Fatalf("publish: %d %+v", code, outcome)
	}

	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("in-flight request: %v %v", resp, err)
	}
	reply, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(reply) != "A ok" {
		t.Fatalf("in-flight body: %q %v", reply, err)
	}
	e.AssertReceipts(1, 0, 0)
	held := e.A.Receipts()[0]
	if held.Generation != first || held.Headers.Get("X-Gateway-Roles") != "WRITER" {
		t.Fatalf("in-flight request reached A under %s with roles %q, want %s and WRITER", held.Generation, held.Headers.Get("X-Gateway-Roles"), first)
	}

	// New requests: alice is refused without reaching A; bob now may write.
	refused, body := e.Exchange(http.MethodPost, "/a/item", "application/json", `{"n":1}`, "Authorization", "Bearer "+aliceToken)
	if refused.StatusCode != http.StatusForbidden {
		t.Fatalf("alice after removal: %d %s", refused.StatusCode, body)
	}
	e.AssertReceipts(1, 0, 0)
	_, refusedID := gatewaytest.RequestID(refused, body)
	if code, _ := e.Request(http.MethodPost, "/a/item", "application/json", `{"n":2}`, "Authorization", "Bearer "+bobToken); code != http.StatusOK {
		t.Fatalf("bob after the new permit: %d", code)
	}
	e.AssertReceipts(2, 0, 0)
	if g := e.A.Receipts()[1].Generation; g != outcome.Generation {
		t.Fatalf("bob's write under %s, want %s", g, outcome.Generation)
	}

	events := e.EventsWhen(func(events []map[string]any) bool {
		return gatewaytest.CountKind(events, audit.RequestForwarded) == 2 && gatewaytest.FindEvent(events, audit.RequestRejected, refusedID) != nil
	})
	if ev := gatewaytest.FindEvent(events, audit.RequestForwarded, held.RequestID); ev == nil || ev["generation"] != first || ev["subject"] != "alice" {
		t.Fatalf("in-flight event %v", ev)
	}
	if ev := gatewaytest.FindEvent(events, audit.RequestRejected, refusedID); ev == nil || ev["generation"] != outcome.Generation || ev["reason"] != "no_permit" {
		t.Fatalf("refusal event %v", ev)
	}
}

// A membership change that is invalid or based on a stale revision is
// refused as a whole; the previous membership keeps applying.
func TestRejectedRoleChangeKeepsMembership(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Fault)
	before := e.Status()
	aliceToken := gatewaytest.Issuer.TokenFor(t, "alice")

	removal := withoutRole(e.ProtectedPolicy(), "WRITER")
	invalid := e.ProtectedPolicy()
	invalid.Permits = append(invalid.Permits, policy.Permit{Role: "ADMIN", Operation: "write-a"})
	duplicate := e.ProtectedPolicy()
	duplicate.Roles = append(duplicate.Roles, policy.Role{ID: "READER"})
	changes := []struct {
		change controller.Change
		status int
		reason string
	}{
		{controller.Change{ID: "unknown-role", Expected: 1, Policy: gatewaytest.MustJSON(invalid)}, http.StatusBadRequest, "UNKNOWN_REFERENCE"},
		{controller.Change{ID: "duplicate-subject", Expected: 1, Policy: gatewaytest.MustJSON(duplicate)}, http.StatusBadRequest, "DUPLICATE_ID"},
		{controller.Change{ID: "stale-removal", Expected: 0, Policy: gatewaytest.MustJSON(removal)}, http.StatusConflict, "STALE"},
	}
	for _, c := range changes {
		outcome, code := e.Publish(c.change)
		if code != c.status || outcome.Reason != c.reason {
			t.Errorf("%s: %d %+v, want %d %s", c.change.ID, code, outcome, c.status, c.reason)
		}
		if s := e.Status(); s.Generation != before.Generation {
			t.Fatalf("%s changed the generation", c.change.ID)
		}
		if code, _ := e.Request(http.MethodPost, "/a/item", "application/json", `{"n":1}`, "Authorization", "Bearer "+aliceToken); code != http.StatusOK {
			t.Fatalf("alice after rejected %s: %d", c.change.ID, code)
		}
	}

	// The valid removal then applies.
	if _, code := e.Publish(controller.Change{ID: "disable-alice", Expected: 1, Policy: gatewaytest.MustJSON(removal)}); code != http.StatusOK {
		t.Fatalf("valid removal: %d", code)
	}
	if code, _ := e.Request(http.MethodPost, "/a/item", "application/json", `{"n":1}`, "Authorization", "Bearer "+aliceToken); code != http.StatusForbidden {
		t.Fatalf("disabled alice: %d", code)
	}
	e.AssertReceipts(len(changes), 0, 0)
}

// A crash during a membership publication leaves either the old or the new
// membership in force after restart, never a mixture, and the transition is
// applied exactly once.
func TestRoleChangeSurvivesCrash(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		point     string
		committed bool
	}{
		{fault.BeforeCommit, false},
		{fault.AfterCommit, true},
		{fault.AfterSwap, true},
	} {
		t.Run(tc.point, func(t *testing.T) {
			e := gatewaytest.NewEnv(t)
			gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
			e.Start(gatewaytest.Binaries.Fault, "GATEWAY_FAULT="+tc.point)
			aliceToken, bobToken := gatewaytest.Issuer.TokenFor(t, "alice"), gatewaytest.Issuer.TokenFor(t, "bob")

			// Removes WRITER from policy and grants READER the write.
			next := withoutRole(e.ProtectedPolicy(), "WRITER")
			next.Permits = append(next.Permits, policy.Permit{Role: "READER", Operation: "write-a"})
			change := controller.Change{ID: "swap-roles", Expected: 1, Policy: gatewaytest.MustJSON(next)}
			if _, code := e.Publish(change); code != 0 {
				t.Fatalf("publication answered %d instead of crashing", code)
			}
			if code := e.WaitExit(); code != fault.ExitCode {
				t.Fatalf("exit code %d, want %d\n%s", code, fault.ExitCode, e.Output)
			}

			e.Start(gatewaytest.Binaries.Fault)
			wantAlice, wantBob, wantRevision := http.StatusOK, http.StatusForbidden, int64(1)
			if tc.committed {
				wantAlice, wantBob, wantRevision = http.StatusForbidden, http.StatusOK, 2
			}
			if s := e.Status(); s.Revision != wantRevision {
				t.Fatalf("restart serves revision %d, want %d", s.Revision, wantRevision)
			}
			aliceCode, _ := e.Request(http.MethodPost, "/a/item", "application/json", `{"n":1}`, "Authorization", "Bearer "+aliceToken)
			bobCode, _ := e.Request(http.MethodPost, "/a/item", "application/json", `{"n":2}`, "Authorization", "Bearer "+bobToken)
			if aliceCode != wantAlice || bobCode != wantBob {
				t.Fatalf("after restart alice %d bob %d, want %d %d", aliceCode, bobCode, wantAlice, wantBob)
			}
			e.AssertReceipts(1, 0, 0)

			// Retrying the same transition applies it exactly once.
			if outcome, code := e.Publish(change); code != http.StatusOK || outcome.Revision != 2 {
				t.Fatalf("retry: %d %+v", code, outcome)
			}
			if code, _ := e.Request(http.MethodPost, "/a/item", "application/json", `{"n":3}`, "Authorization", "Bearer "+aliceToken); code != http.StatusForbidden {
				t.Fatalf("alice after retry: %d", code)
			}
		})
	}
}
