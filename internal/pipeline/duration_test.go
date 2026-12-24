// The outcome record's duration_ms is the request's measured time, whatever
// the outcome: forwarded, refused, answered as a preflight or ended by a panic.

package pipeline

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// authorityWait is how long a request waits in Current, long enough that a
// duration in the wrong unit cannot pass for it.
const authorityWait = 1500 * time.Millisecond

// waitingAuthority waits authorityWait in Current before serving g, and
// panics once armed, so a request can fail inside enforcement after waiting.
type waitingAuthority struct {
	fixedAuthority
	armed bool
}

func (a *waitingAuthority) Current() *compile.Generation {
	// The fake clock reads this sleep as the request's elapsed time.
	synctest.Sleep(authorityWait)
	if a.armed {
		panic("broken authority")
	}
	return a.g
}

// Inside synctest's fake clock the authority's wait is the whole duration of
// every request, so each outcome record's duration_ms must read it.
func TestDurationMeasuresTheRequest(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g, err := compile.Compile(policy.Policy{
			SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
			Upstreams: []policy.Upstream{{ID: "A", Dial: "127.0.0.1:9"}},
			APIs: []policy.API{{ID: "a", Upstream: "A", CORS: &policy.CORS{
				Origins: []string{"https://shop.example.com"}, Methods: []string{http.MethodGet},
			}}},
			Operations: []policy.Operation{public("GET", "/a/x")},
		}, 1, time.Time{}, policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "audit.log")
		log := audit.OpenAudit(path, audit.Settings{MaxBytes: 1 << 20, MaxFiles: 2})
		authority := &waitingAuthority{fixedAuthority: fixedAuthority{g}}
		h, err := New(Deps{Authority: authority, Audit: log, Observations: monitor.New(policy.DefaultWindow, policy.DefaultAPIs), Limiter: NewLimiter(policy.DefaultRateCounters), Clock: NewClock(), AuditTimeout: time.Second,
			Forward: func(w http.ResponseWriter, _ *http.Request) error {
				w.WriteHeader(http.StatusOK)
				return nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		preflight := httptest.NewRequest(http.MethodOptions, "/a/x", nil)
		preflight.Header.Set("Origin", "https://shop.example.com")
		preflight.Header.Set("Access-Control-Request-Method", http.MethodGet)
		requests := []struct {
			name, kind string
			req        *http.Request
		}{
			{"forwarded", audit.RequestForwarded, httptest.NewRequest(http.MethodGet, "/a/x", nil)},
			{"refused", audit.RequestRejected, httptest.NewRequest(http.MethodGet, "/a/missing", nil)},
			{"preflight", "request.preflight", preflight},
			{"panicking", audit.RequestRejected, httptest.NewRequest(http.MethodGet, "/a/x", nil)},
		}
		ids := make([]string, len(requests))
		measured := make([]time.Duration, len(requests))
		for i, tc := range requests {
			if tc.name == "panicking" {
				authority.armed = true
			}
			rec := httptest.NewRecorder()
			start := time.Now()
			h.ServeHTTP(rec, tc.req)
			measured[i] = time.Since(start)
			ids[i] = rec.Header().Get(compile.RequestIDHeader)
		}
		if err := log.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		// A request's last record is its outcome; an admission shares its ID.
		byID := map[string]map[string]any{}
		lines := bufio.NewScanner(file)
		for lines.Scan() {
			var e map[string]any
			if err := json.Unmarshal(lines.Bytes(), &e); err != nil {
				t.Fatal(err)
			}
			if id, ok := e["request_id"].(string); ok {
				byID[id] = e
			}
		}
		if err := lines.Err(); err != nil {
			t.Fatal(err)
		}
		want := float64(authorityWait) / float64(time.Millisecond)
		for i, tc := range requests {
			e := byID[ids[i]]
			ms, ok := e["duration_ms"].(float64)
			limit := float64(measured[i]) / float64(time.Millisecond)
			if e["kind"] != tc.kind || !ok || ms < want || ms > limit {
				t.Errorf("%s: record %v, want kind %s with duration_ms in [%v, %v]", tc.name, e, tc.kind, want, limit)
			}
		}
	})
}
