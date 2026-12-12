// Stage expectations, summary counts and request-record selectors for audit
// events read from a test deployment.

package gatewaytest

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

// ExpectedStages builds the full stage map for a request event: the listed
// stages passed, the terminal stage has the given result, and every other
// stage was not evaluated.
func ExpectedStages(passed []string, terminal, result string) map[string]any {
	stages := map[string]any{}
	for _, name := range audit.StageNames() {
		stages[name] = audit.StageNotRun
	}
	for _, name := range passed {
		stages[name] = audit.StagePass
	}
	if terminal != "" {
		stages[terminal] = result
	}
	return stages
}

// Public marks the authentication stages of a public operation as not
// applicable: it reads no token. Its rate stage stays as given, since a public
// operation may carry a per-address rate rule.
func Public(stages map[string]any) map[string]any {
	stages["JWT"] = audit.StageNotApplicable
	stages["RBAC"] = audit.StageNotApplicable
	return stages
}

// Unrated marks rate limiting as not applicable, for an operation without a
// rate rule.
func Unrated(stages map[string]any) map[string]any {
	stages["RATE"] = audit.StageNotApplicable
	return stages
}

// RequestID returns a data-plane response's status and the request_id its
// JSON body names, empty when the body names none.
func RequestID(resp *http.Response, body string) (int, string) {
	var reply struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal([]byte(body), &reply); err != nil {
		return resp.StatusCode, ""
	}
	return resp.StatusCode, reply.RequestID
}

// SameStages reports whether two stage maps encode to the same JSON.
func SameStages(got any, want map[string]any) bool {
	a, err := json.Marshal(got)
	if err != nil {
		return false
	}
	b, err := json.Marshal(want)
	if err != nil {
		return false
	}
	return bytes.Equal(a, b)
}

// IngressSummary stops the gateway gracefully, so it writes the ingress
// refusals counted since its last summary, and returns every summary's
// counts by reason. The gateway must have been started Interruptible.
func (e *Env) IngressSummary() map[string]int {
	e.T.Helper()
	e.Shutdown()
	return SummaryCounts(e.T, e.AuditEvents())
}

// SummaryCounts adds up the ingress summaries among events by reason. It
// fails t when a summary's counts are not an object of whole numbers, so a
// changed summary shape never reads as zero refusals.
func SummaryCounts(t testing.TB, events []map[string]any) map[string]int {
	t.Helper()
	counts := map[string]int{}
	for _, ev := range events {
		if ev["kind"] != "audit.ingress_summary" {
			continue
		}
		reasons, ok := ev["counts"].(map[string]any)
		if !ok {
			t.Fatalf("ingress summary without a counts object: %v", ev)
		}
		for reason, n := range reasons {
			count, ok := n.(float64)
			if !ok || count < 0 || count != float64(int(count)) {
				t.Fatalf("ingress summary count %s is %v, not a whole number", reason, n)
			}
			counts[reason] += int(count)
		}
	}
	return counts
}

// SummaryRefusals adds up the refusals the ingress summaries among events
// count (keys <STAGE>/<reason>/<operation>), those over a client address's
// budget of recorded refusals a minute.
func SummaryRefusals(t testing.TB, events []map[string]any) int {
	t.Helper()
	total := 0
	for reason, n := range SummaryCounts(t, events) {
		if strings.Contains(reason, "/") {
			total += n
		}
	}
	return total
}

// RecordOf returns a record of one of the requests ids among events, or nil
// when none has one.
func RecordOf(events []map[string]any, ids []string) map[string]any {
	wanted := map[any]bool{}
	for _, id := range ids {
		wanted[id] = true
	}
	for _, ev := range events {
		if wanted[ev["request_id"]] {
			return ev
		}
	}
	return nil
}
