// Live and stored views of a request report the same final record time.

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

func TestForwardedEventMatchesFinalRecordTime(t *testing.T) {
	t.Parallel()
	g, err := compile.Compile(policy.Policy{
		SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "A", Dial: "127.0.0.1:9"}}, APIs: []policy.API{{ID: "a", Upstream: "A"}},
		Operations: []policy.Operation{public(http.MethodGet, "/a/x")},
	}, 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.log")
	const size = 1 << 20
	log := audit.OpenAudit(path, audit.Settings{MaxBytes: size, MaxFiles: 2})
	t.Cleanup(func() {
		if err := log.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	observations := monitor.New(policy.DefaultWindow, policy.DefaultAPIs)
	var finished time.Time
	forward := func(w http.ResponseWriter, r *http.Request) error {
		select {
		case <-r.Context().Done():
			return r.Context().Err()
		case <-time.After(25 * time.Millisecond):
		}
		w.WriteHeader(http.StatusOK)
		finished = time.Now().UTC()
		return nil
	}
	h, err := New(Deps{
		Authority: fixedAuthority{g}, Audit: log, Observations: observations,
		Limiter: NewLimiter(policy.DefaultRateCounters), Clock: NewClock(), AuditTimeout: time.Second, Forward: forward,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/a/x", nil))
	if rec.Code != http.StatusOK || finished.IsZero() {
		t.Fatalf("forwarded response status %d, finished at %v", rec.Code, finished)
	}
	if err := log.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	live := observations.Recent(nil, 0)
	stored, err := monitor.Search(t.Context(), []string{path}, nil, monitor.Query{}, 10, size)
	if err != nil {
		t.Fatal(err)
	}
	ref := rec.Header().Get(compile.RequestIDHeader)
	if ref == "" || len(live) != 1 || len(stored.Items) != 1 || live[0].RequestID != ref || stored.Items[0].RequestID != ref {
		t.Fatalf("want one live event and one stored outcome for %q, got %v and %v", ref, live, stored.Items)
	}
	if !live[0].Time.Equal(stored.Items[0].Time) {
		t.Fatalf("live event time %s differs from stored final record time %s", live[0].Time.Format(time.RFC3339Nano), stored.Items[0].Time.Format(time.RFC3339Nano))
	}
	if stored.Items[0].Time.Before(finished) {
		t.Fatalf("final record time %s precedes forward completion %s", stored.Items[0].Time.Format(time.RFC3339Nano), finished.Format(time.RFC3339Nano))
	}
}
