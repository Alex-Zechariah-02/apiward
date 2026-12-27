// The gateway's own answers show the live view the time their record keeps.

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

// lateAuthority answers after a wait, so that a record's time differs from the
// request's arrival on every clock; broken, it panics instead.
type lateAuthority struct {
	fixedAuthority
	broken *bool
}

func (a lateAuthority) Current() *compile.Generation {
	<-time.After(25 * time.Millisecond)
	if *a.broken {
		panic("no generation")
	}
	return a.g
}

func TestOwnAnswersMatchFinalRecordTime(t *testing.T) {
	t.Parallel()
	g, err := compile.Compile(policy.Policy{
		SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "A", Dial: "127.0.0.1:9"}}, APIs: []policy.API{{ID: "a", Upstream: "A"}},
		Operations: []policy.Operation{public(http.MethodGet, "/a/x"), public(http.MethodOptions, "/a/x")},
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
	observations := monitor.New(time.Now(), policy.DefaultWindow, policy.DefaultAPIs)
	broken := false
	h, err := New(Deps{
		Authority: lateAuthority{fixedAuthority{g}, &broken}, Audit: log, Observations: observations,
		Limiter: NewLimiter(policy.DefaultRateCounters), AuditTimeout: time.Second,
		Forward: func(http.ResponseWriter, *http.Request) error { panic("forwarding failed") },
	})
	if err != nil {
		t.Fatal(err)
	}
	wanted := map[string]int{}
	for _, tc := range []struct {
		method, path, hops string
		status             int
		broken             bool
	}{
		{http.MethodGet, "/none", "", http.StatusNotFound, false},
		{http.MethodOptions, "/a/x", "0", http.StatusNoContent, false},
		{http.MethodGet, "/a/x", "", http.StatusInternalServerError, false},
		{http.MethodGet, "/a/x", "", http.StatusInternalServerError, true},
	} {
		broken = tc.broken
		r := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, nil)
		if tc.hops != "" {
			r.Header.Set("Max-Forwards", tc.hops)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != tc.status {
			t.Fatalf("%s %s answered %d, want %d", tc.method, tc.path, rec.Code, tc.status)
		}
		wanted[rec.Header().Get(compile.RequestIDHeader)] = tc.status
	}
	if err := log.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	stored, err := monitor.SearchLog(t.Context(), log, nil, monitor.Query{}, 10, size)
	if err != nil {
		t.Fatal(err)
	}
	times := map[string]time.Time{}
	for _, item := range stored.Items {
		times[item.RequestID] = item.Time
	}
	live := observations.Recent(nil, 0)
	if len(live) != len(wanted) || len(times) != len(wanted) {
		t.Fatalf("%d live and %d stored events, want %d of each", len(live), len(times), len(wanted))
	}
	for _, item := range live {
		if at, ok := times[item.RequestID]; !ok || !item.Time.Equal(at) {
			t.Errorf("the %d answer is live at %s and stored at %s", wanted[item.RequestID], item.Time.Format(time.RFC3339Nano), at.Format(time.RFC3339Nano))
		}
	}
}
