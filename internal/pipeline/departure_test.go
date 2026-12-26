// Requests that end between their checks and the forwarder: the client left,
// or the admission was not saved in time.

package pipeline

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// departed is the context of a client that left just after its admission was
// saved: the save's wait saw no signal, and Err reports the departure.
type departed struct{ context.Context }

func (departed) Err() error { return context.Canceled }

func TestUnsentRequestIsRejected(t *testing.T) {
	t.Parallel()
	left, cancel := context.WithCancel(t.Context())
	cancel()
	late, done := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer done()
	for _, tc := range []struct {
		name                 string
		ctx                  context.Context
		stage, reason, retry string
	}{
		{"left during the save", left, "AUDIT", "client_cancelled", ""},
		{"left after the save", departed{context.Background()}, "BIND", "client_cancelled", ""},
		{"save past its deadline", late, "AUDIT", "audit_timeout", "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sent := false
			rec, records, _ := exchange(t, setup{ops: []policy.Operation{public(http.MethodGet, "/a/x")},
				forward: func(http.ResponseWriter, *http.Request) error {
					sent = true
					return nil
				}}, httptest.NewRequestWithContext(tc.ctx, http.MethodGet, "/a/x", nil))
			if sent {
				t.Error("the request was handed to the forwarder")
			}
			if e := last(records); e["kind"] != "request.rejected" || e["stage"] != tc.stage || e["reason"] != tc.reason {
				t.Errorf("recorded as %v", e)
			}
			if got := rec.Header().Get("Retry-After"); rec.Code != http.StatusServiceUnavailable || got != tc.retry {
				t.Errorf("answer %d with Retry-After %q, want 503 with %q", rec.Code, got, tc.retry)
			}
		})
	}
}

// The reverse proxy clears the headers once it has passed on an informational
// response, so a failure after it is answered with the reference set again.
func TestRefusalRestoresReference(t *testing.T) {
	t.Parallel()
	rec, records, _ := exchange(t, setup{ops: []policy.Operation{public(http.MethodGet, "/a/x")},
		forward: func(w http.ResponseWriter, _ *http.Request) error {
			clear(w.Header())
			return errors.New("the upstream closed the connection")
		}}, httptest.NewRequest(http.MethodGet, "/a/x", nil))
	if got := rec.Header().Get("X-Request-Id"); got == "" || got != last(records)["request_id"] {
		t.Fatalf("answer %d with X-Request-Id %q, recorded as %v", rec.Code, got, last(records))
	}
}
