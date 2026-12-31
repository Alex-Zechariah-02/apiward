// An idle live-traffic stream gets a heartbeat every 15 seconds.

package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// beatRecorder notes when the stream flushed each of its parts.
type beatRecorder struct {
	*httptest.ResponseRecorder
	opened time.Time
	at     []time.Duration
}

func (r *beatRecorder) SetWriteDeadline(time.Time) error { return nil }

func (r *beatRecorder) Flush() { r.at = append(r.at, time.Since(r.opened)) }

func TestEventStreamRepeatsItsHeartbeat(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := openController(t)
		s := testServer(c)
		token, session, err := s.sessions.Create(t.Context(), "ops", 1, time.Now(), acceptSession)
		if err != nil {
			t.Fatal(err)
		}
		viewing, cancel := context.WithTimeout(t.Context(), 50*time.Second)
		defer cancel()
		rec := &beatRecorder{ResponseRecorder: httptest.NewRecorder(), opened: time.Now()}
		req := httptest.NewRequestWithContext(viewing, http.MethodGet, "/admin/events/stream", nil)
		req.Header.Set("Accept", "text/event-stream")
		s.handleEventStream(rec, req, caller{session: session, token: token})
		if want := ": connected\n\n" + strings.Repeat(": heartbeat\n\n", 3); rec.Body.String() != want {
			t.Errorf("stream sent %q, want %q", rec.Body, want)
		}
		if want := []time.Duration{0, 15 * time.Second, 30 * time.Second, 45 * time.Second}; !slices.Equal(rec.at, want) {
			t.Errorf("parts sent after %v, want %v", rec.at, want)
		}
	})
}
