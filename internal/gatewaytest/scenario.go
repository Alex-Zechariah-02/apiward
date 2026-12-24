// Catalogue scenarios run through the gateway against the fixture APIs, and
// the comparison of their results.

package gatewaytest

import (
	"encoding/json"
	"maps"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	fixture "github.com/Alex-Zechariah-02/apiward/internal/testfixture"
)

// StepResult is what one catalogue step produced, as seen by the client, the
// fixture and the audit log.
type StepResult struct {
	Status    int
	Operation string // operation the fixture ran
	Effect    string
}

// RunScenarios replays the catalogue sequence through the gateway, each step
// with a genuine token for its subject, and checks every step against the
// catalogue's expected fixture outcome, the fixture's own receipt and the
// gateway's event for the same request. A step must run each operation of the
// catalogue.
func RunScenarios(t *testing.T, e *Env, fixtures map[string]*FixtureProcess, c fixture.Catalogue) []StepResult {
	t.Helper()
	apiOf := map[string]string{}
	for _, op := range c.Operations {
		apiOf[op.ID] = op.API
	}
	targets := scenarioTargets(t, fixtures, apiOf, c.Scenarios)
	roles := CatalogueRoles(c)
	generation := e.Status().Generation

	var results []StepResult
	// One step at a time: the receipt counts taken around a step belong to that step.
	for i, sc := range c.Scenarios {
		target := targets[i]
		before := ReceiptCounts(fixtures)
		stateBefore := target.State().SHA256

		contentType := ""
		if len(sc.Body) > 0 {
			contentType = "application/json"
		}
		var header []string
		if sc.Subject != "" {
			header = Bearer(t, sc.Subject)
		}
		resp, body := e.Exchange(sc.Method, sc.Path, contentType, string(sc.Body), header...)

		after := ReceiptCounts(fixtures)
		if sc.GatewayStage != "" {
			checkGatewayRefusal(t, e, sc, resp.StatusCode, body, before, after, target.State().SHA256 != stateBefore)
			results = append(results, StepResult{Status: resp.StatusCode})
			continue
		}
		for name := range after {
			want := before[name]
			if name == target.Name {
				want++
			}
			if after[name] != want {
				t.Fatalf("%s: receipts %v -> %v, want exactly one new receipt at %s", sc.Name, before, after, target.Name)
			}
		}
		receipt := target.Receipts()[after[target.Name]-1]
		changed := target.State().SHA256 != stateBefore

		switch {
		case resp.StatusCode != sc.Status:
			t.Errorf("%s: status %d, want %d (%s)", sc.Name, resp.StatusCode, sc.Status, body)
		case resp.Header.Get("X-Service") != target.Name:
			t.Errorf("%s: answered by %q, want %s", sc.Name, resp.Header.Get("X-Service"), target.Name)
		case receipt.Operation != sc.Operation:
			t.Errorf("%s: fixture ran %q, want %q", sc.Name, receipt.Operation, sc.Operation)
		case receipt.Generation != generation || receipt.RequestID == "":
			t.Errorf("%s: receipt generation %q request %q, want generation %s", sc.Name, receipt.Generation, receipt.RequestID, generation)
		case receipt.Authorization:
			t.Errorf("%s: a credential reached the fixture", sc.Name)
		case receipt.Subject != sc.Subject || receipt.Roles != roles[sc.Subject]:
			t.Errorf("%s: fixture saw subject %q roles %q, want %q %q", sc.Name, receipt.Subject, receipt.Roles, sc.Subject, roles[sc.Subject])
		case changed != sc.ChangesState || receipt.Effect != sc.Effect:
			t.Errorf("%s: changed %v effect %q, want %v %q", sc.Name, changed, receipt.Effect, sc.ChangesState, sc.Effect)
		case len(sc.Response) > 0 && !sc.Matches([]byte(body)):
			t.Errorf("%s: response %s, want %s", sc.Name, body, sc.Response)
		}

		// The gateway must have selected the same operation the fixture ran.
		events := e.EventsWhen(func(events []map[string]any) bool {
			return FindEvent(events, audit.RequestForwarded, receipt.RequestID) != nil
		})
		forwarded := FindEvent(events, audit.RequestForwarded, receipt.RequestID)
		subject := ""
		if raw, present := forwarded["subject"]; present {
			var ok bool
			subject, ok = raw.(string)
			if !ok {
				t.Fatalf("%s: gateway event subject has type %T, want string", sc.Name, raw)
			}
		}
		if forwarded == nil || forwarded["operation"] != receipt.Operation || forwarded["api"] != apiOf[sc.Operation] ||
			forwarded["generation"] != generation || subject != receipt.Subject {
			t.Errorf("%s: gateway event %v does not match fixture receipt %+v", sc.Name, forwarded, receipt)
		}
		// The upstream's share of the request, in milliseconds; a coarse
		// monotonic clock (Windows) may read a fast local exchange as 0.
		var upstream float64
		if raw, present := forwarded["upstream_ms"]; present {
			var ok bool
			upstream, ok = raw.(float64)
			if !ok {
				t.Errorf("%s: upstream_ms has type %T, want number", sc.Name, raw)
			}
		}
		var duration float64
		if raw, present := forwarded["duration_ms"]; present {
			var ok bool
			duration, ok = raw.(float64)
			if !ok {
				t.Errorf("%s: duration_ms has type %T, want number", sc.Name, raw)
			}
		}
		if upstream < 0 || upstream > duration {
			t.Errorf("%s: upstream_ms %v, want 0 to duration_ms %v", sc.Name, upstream, duration)
		}
		results = append(results, StepResult{resp.StatusCode, receipt.Operation, receipt.Effect})
	}
	for _, op := range c.Operations {
		if !slices.ContainsFunc(results, func(r StepResult) bool { return r.Operation == op.ID }) {
			t.Errorf("no step ran the catalogue operation %s", op.ID)
		}
	}
	return results
}

// scenarioTargets resolves each scenario's fixture through its operation's
// API before any step runs, failing the test on an unknown operation or an
// API that no fixture serves.
func scenarioTargets(t *testing.T, fixtures map[string]*FixtureProcess, apiOf map[string]string, scenarios []fixture.Scenario) []*FixtureProcess {
	t.Helper()
	targets := make([]*FixtureProcess, 0, len(scenarios))
	for _, sc := range scenarios {
		api, ok := apiOf[sc.Operation]
		if !ok {
			t.Fatalf("%s: operation %q is not in the catalogue", sc.Name, sc.Operation)
		}
		target, ok := fixtures[api]
		if !ok || target == nil {
			t.Fatalf("%s: no fixture serves API %q", sc.Name, api)
		}
		targets = append(targets, target)
	}
	return targets
}

// checkGatewayRefusal checks a step the gateway must refuse: the expected
// status, no receipt at any fixture, no state change, and a rejection event
// at the expected stage for the request the client was told about.
func checkGatewayRefusal(t *testing.T, e *Env, sc fixture.Scenario, status int, body string, before, after map[string]int, changed bool) {
	t.Helper()
	if status != sc.GatewayStatus {
		t.Errorf("%s: status %d, want %d from the gateway (%s)", sc.Name, status, sc.GatewayStatus, body)
	}
	if !maps.Equal(before, after) || changed {
		t.Errorf("%s: receipts %v -> %v, state changed %v; the gateway must refuse it first", sc.Name, before, after, changed)
	}
	var reply struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal([]byte(body), &reply); err != nil {
		t.Fatalf("%s: rejection body: %v", sc.Name, err)
	}
	events := e.EventsWhen(func(events []map[string]any) bool {
		return FindEvent(events, audit.RequestRejected, reply.RequestID) != nil
	})
	rejected := FindEvent(events, audit.RequestRejected, reply.RequestID)
	if rejected == nil || rejected["stage"] != sc.GatewayStage || rejected["subject"] != sc.Subject {
		t.Errorf("%s: rejection event %v, want stage %s for subject %s", sc.Name, rejected, sc.GatewayStage, sc.Subject)
	}
}

func FindEvent(events []map[string]any, kind, requestID string) map[string]any {
	for _, ev := range events {
		if ev["kind"] == kind && ev["request_id"] == requestID {
			return ev
		}
	}
	return nil
}
