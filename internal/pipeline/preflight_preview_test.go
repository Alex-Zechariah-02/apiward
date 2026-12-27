// Preflights in an impact preview: what one asked about is not recorded, so
// none counts as previewed, whichever check answered it.

package pipeline

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func TestPreflightsAreNeverPreviewed(t *testing.T) {
	t.Parallel()
	const origin = "https://shop.example.com"
	browser := func(change func(*policy.API, *policy.Operation)) policy.Policy {
		api := policy.API{ID: "a", Upstream: "A", CORS: &policy.CORS{Origins: []string{origin}, Methods: []string{http.MethodGet}}}
		read := public(http.MethodGet, "/a/*")
		read.API = api.ID
		change(&api, &read)
		return policy.Policy{SchemaVersion: policy.LatestSchemaVersion, Profile: policy.ProfileCore,
			Upstreams: []policy.Upstream{{ID: "A", Dial: "127.0.0.1:9"}}, APIs: []policy.API{api}, Operations: []policy.Operation{read}}
	}
	compiled := func(p policy.Policy) *compile.Generation {
		g, err := compile.Compile(p, 1, time.Time{}, policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	candidate := compiled(browser(func(*policy.API, *policy.Operation) {}))
	for name, tc := range map[string]struct {
		policy policy.Policy
		origin string
		code   compile.Code // of the last of two preflights
		status int
	}{
		"allowed":        {browser(func(*policy.API, *policy.Operation) {}), origin, compile.CodePreflight, http.StatusNoContent},
		"refused origin": {browser(func(*policy.API, *policy.Operation) {}), "https://other.example.com", compile.CodeCORS, http.StatusNoContent},
		"rate": {browser(func(_ *policy.API, read *policy.Operation) {
			read.Rate = &policy.RateRule{Algorithm: compile.RateAlgorithm, Count: 1, WindowSeconds: 60, Key: compile.RateKeyAddress}
		}), origin, compile.CodeRateLimited, http.StatusTooManyRequests},
		"address":           {browser(func(api *policy.API, _ *policy.Operation) { api.AllowAddresses = []string{"198.51.100.0/24"} }), origin, compile.CodeAddress, http.StatusForbidden},
		"no browser access": {browser(func(api *policy.API, _ *policy.Operation) { api.CORS = nil }), origin, compile.CodeMethod, http.StatusMethodNotAllowed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			log := audit.OpenAudit(filepath.Join(t.TempDir(), "audit.log"), audit.Settings{MaxBytes: 4 << 20, MaxFiles: 4})
			t.Cleanup(func() {
				if err := log.Close(context.Background()); err != nil {
					t.Error(err)
				}
			})
			seen := monitor.New(time.Now(), policy.DefaultWindow, policy.DefaultAPIs)
			h, err := New(Deps{Authority: fixedAuthority{compiled(tc.policy)}, Audit: log, Observations: seen,
				Limiter: NewLimiter(policy.DefaultRateCounters), AuditTimeout: time.Second,
				Forward: func(http.ResponseWriter, *http.Request) error { return nil }})
			if err != nil {
				t.Fatal(err)
			}
			var last *httptest.ResponseRecorder
			for range 2 {
				r := httptest.NewRequest(http.MethodOptions, "/a/items", nil)
				r.Header.Set("Origin", tc.origin)
				r.Header.Set("Access-Control-Request-Method", http.MethodGet)
				last = httptest.NewRecorder()
				h.ServeHTTP(last, r)
			}
			if last.Code != tc.status {
				t.Errorf("status %d, want %d", last.Code, tc.status)
			}
			events := seen.Snapshot()
			if len(events) != 2 || events[0].Code == nil || *events[0].Code != tc.code.String() {
				t.Fatalf("events %+v, want two, the newest with code %s", events, tc.code)
			}
			for _, event := range events {
				if _, _, _, gap := monitor.PreviewDecision(candidate, event); gap != monitor.GapRequest {
					t.Errorf("code %s: gap %d, want %d", *event.Code, gap, monitor.GapRequest)
				}
			}
		})
	}
}
