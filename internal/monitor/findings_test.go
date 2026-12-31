// The advice checks against fixed generations, traffic and security log files.

package monitor

import (
	"net/http"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/timetest"
)

func adviceGeneration(t *testing.T) *compile.Generation {
	t.Helper()
	g, err := compile.Compile(policy.Policy{
		SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "A", Dial: "127.0.0.1:9"}},
		APIs:      []policy.API{{ID: "a", Upstream: "A", ResponseHeaders: &policy.ResponseHeaders{HSTS: true}}},
		Operations: []policy.Operation{
			{ID: "open", API: "a", Method: "GET", Target: "/open", Access: "allow", Auth: "none"},
			{ID: "limited", API: "a", Method: "GET", Target: "/limited", Access: "allow", Auth: "none", Rate: &policy.RateRule{Algorithm: "sliding-window", Count: 5, WindowSeconds: 60, Key: "client_address"}},
			{ID: "orphan", API: "a", Method: "GET", Target: "/orphan", Access: "allow", Auth: "required", Rate: &policy.RateRule{Algorithm: "sliding-window", Count: 5, WindowSeconds: 60, Key: "subject"}},
			{ID: "read", API: "a", Method: "GET", Target: "/read", Access: "allow", Auth: "required"},
			{ID: "off", API: "a", Method: "GET", Target: "/off", Access: "deny", Auth: "none"},
		},
		Roles:   []policy.Role{{ID: "READER"}, {ID: "IDLE"}},
		Permits: []policy.Permit{{Role: "READER", Operation: "read"}},
	}, 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func ids(items []Finding) []string {
	out := []string{}
	for _, item := range items {
		out = append(out, item.ID+":"+item.Object)
	}
	return out
}

// The configuration warnings follow the fixed rules, in the fixed order, and
// a switched-off endpoint raises none. HSTS is reported once per API, and only
// when the gateway serves plain HTTP itself.
func TestConfigurationWarnings(t *testing.T) {
	g := adviceGeneration(t)
	got := ids(ConfigurationWarnings(g, true))
	want := []string{"W1:open", "W2:orphan", "W5:a", "W3:IDLE", "W4:read"}
	if !slices.Equal(got, want) {
		t.Errorf("plain HTTP: warnings %v, want %v", got, want)
	}
	got = ids(ConfigurationWarnings(g, false))
	want = []string{"W1:open", "W2:orphan", "W3:IDLE", "W4:read"}
	if !slices.Equal(got, want) {
		t.Errorf("host listener: warnings %v, want %v", got, want)
	}
}

func TestUnusedPermissions(t *testing.T) {
	g := adviceGeneration(t)
	now := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	few := PermitSnapshot{Used: map[[2]string]time.Time{}, Requests: 10, Since: now.Add(-2 * time.Hour)}
	if report := UnusedPermissions(g, few, now); report.Withheld == nil || len(report.Items) != 0 || report.WindowDays != UseWindowDays {
		t.Errorf("too few requests: %+v", report)
	}
	recent := PermitSnapshot{Used: map[[2]string]time.Time{}, Requests: unusedMinRequests, Since: now.Add(-time.Minute)}
	if report := UnusedPermissions(g, recent, now); report.Withheld == nil {
		t.Errorf("too short a span: %+v", report)
	}
	enough := PermitSnapshot{Used: map[[2]string]time.Time{}, Requests: unusedMinRequests, Since: now.Add(-2 * time.Hour)}
	report := UnusedPermissions(g, enough, now)
	if report.Withheld != nil || !slices.Equal(ids(report.Items), []string{"U1:READER → read"}) || report.WindowDays != UseWindowDays {
		t.Errorf("unused: %+v", report)
	}
	enough.Used[[2]string{"READER", "read"}] = now.Add(-permitUseWindow - time.Hour)
	if report := UnusedPermissions(g, enough, now); len(report.Items) != 1 {
		t.Errorf("older than 30 days should still be unused: %+v", report)
	}
	enough.Used[[2]string{"READER", "read"}] = now.Add(-time.Hour)
	if report := UnusedPermissions(g, enough, now); len(report.Items) != 0 {
		t.Errorf("an admitted request in the last 30 days uses it: %+v", report)
	}
}

// pass lets d of the fake clock go by.
func pass(t *testing.T, d time.Duration) {
	t.Helper()
	if err := timetest.Elapse(t.Context(), d); err != nil {
		t.Fatal(err)
	}
}

// A refusal spike needs enough refusals and a sharp rise over the period
// before; steady refusals are not a spike. What the window has dropped still counts, so
// a flood does not hide itself.
func TestRefusalSpike(t *testing.T) {
	now := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	const oldest = 30 * time.Minute // the longest from below
	burst := func(count int, decision string, from, span time.Duration) []audit.Event {
		var out []audit.Event
		for n := range count {
			recorded := "forwarded"
			if decision == "refused" {
				recorded = "reject"
			}
			out = append(out, audit.Event{Time: now.Add(-from + span*time.Duration(n)/time.Duration(count)), Decision: recorded, Status: http.StatusOK})
		}
		return out
	}
	for _, tc := range []struct {
		name   string
		window int
		events []audit.Event
		spike  bool
	}{
		{"quiet before, a burst now", 1000, burst(spikeMinRefusals+5, "refused", 50*time.Second, 40*time.Second), true},
		{"below the minimum", 1000, burst(spikeMinRefusals-1, "refused", 50*time.Second, 40*time.Second), false},
		{"steady refusals", 1000, append(burst(300, "refused", 15*time.Minute, 14*time.Minute), burst(spikeMinRefusals+5, "refused", 50*time.Second, 40*time.Second)...), false},
		{"mostly allowed now", 1000, append(burst(spikeMinRefusals+5, "refused", 50*time.Second, 40*time.Second), burst(100, "allowed", 50*time.Second, 40*time.Second)...), false},
		{"rise over allowed traffic", 1000, append(append(burst(300, "allowed", 15*time.Minute, 14*time.Minute), burst(5, "refused", 10*time.Minute, time.Minute)...), burst(30, "refused", 50*time.Second, 40*time.Second)...), true},
		{"a burst after the window dropped part of the period before", 100, append(burst(300, "refused", 15*time.Minute, 14*time.Minute), burst(spikeMinRefusals+5, "refused", 50*time.Second, 40*time.Second)...), false},
		{"a flood that fills the window", 100, append(burst(300, "allowed", 15*time.Minute, 14*time.Minute), burst(500, "refused", 50*time.Second, 40*time.Second)...), true},
		{"steady refusals until the period before", 1000, append(burst(300, "refused", 30*time.Minute, 13*time.Minute), burst(spikeMinRefusals+5, "refused", 50*time.Second, 40*time.Second)...), true},
		{"dropped requests older than the period before", 100, append(burst(300, "allowed", 30*time.Minute, time.Minute), burst(spikeMinRefusals+5, "refused", 50*time.Second, 40*time.Second)...), true},
	} {
		synctest.Test(t, func(t *testing.T) {
			o, begin := New(time.Now(), tc.window, 1), time.Now()
			slices.SortFunc(tc.events, func(a, b audit.Event) int { return a.Time.Compare(b.Time) })
			for _, event := range tc.events {
				pass(t, time.Until(begin.Add(oldest-now.Sub(event.Time))))
				o.Record(event)
			}
			pass(t, time.Until(begin.Add(oldest)))
			if got := RefusalSpike(o) != nil; got != tc.spike {
				t.Errorf("%s: spike %t, want %t", tc.name, got, tc.spike)
			}
		})
	}
}

// The host clock may step while requests come in. Their time stamps then say nothing
// about how long ago they came.
func TestRefusalSpikeOutlivesAClockStep(t *testing.T) {
	t.Parallel()
	for _, step := range []time.Duration{-time.Hour, -2 * time.Minute, 2 * time.Minute, time.Hour} {
		synctest.Test(t, func(t *testing.T) {
			o := New(time.Now(), 1000, 1)
			for range spikeMinRefusals {
				o.Record(audit.Event{Time: time.Now().Add(step).UTC(), Decision: "reject"})
			}
			pass(t, spikeWindow/2)
			if RefusalSpike(o) == nil {
				t.Errorf("a clock step of %v hid the refusals", step)
			}
			pass(t, spikeWindow)
			if RefusalSpike(o) != nil {
				t.Errorf("after a clock step of %v the alert stays", step)
			}
		})
	}
}

func TestSortFindingsRanksAnUnknownSeverityLast(t *testing.T) {
	t.Parallel()
	// IDs run against severity, so a tie between two ranks shows as ID order.
	items := []Finding{
		{ID: "A1", Severity: "urgent"},
		{ID: "B1", Severity: "info"},
		{ID: "C1", Severity: "low"},
		{ID: "D1", Severity: "medium"},
		{ID: "E1", Severity: "high"},
		{ID: "F1", Severity: "critical"},
	}
	SortFindings(items)
	got := []string{}
	for _, item := range items {
		got = append(got, item.ID)
	}
	if want := []string{"F1", "E1", "D1", "C1", "B1", "A1"}; !slices.Equal(got, want) {
		t.Fatalf("order %v, want %v: severities rank critical to info, and one outside the set ranks last", got, want)
	}
}
