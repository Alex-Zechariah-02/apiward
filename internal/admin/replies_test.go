// Admin failure replies: what a client that has gone away still leaves on
// record.

package admin

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
)

// A part of the gateway that fails while the client has already gone is
// still counted; only the client's own cancellation is not.
func TestFailCountsCauseAfterClientLeft(t *testing.T) {
	c := withPassword(t, "a long and unusual test password")
	s := testServer(c)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := httptest.NewRequest(http.MethodGet, "/admin/status", nil).WithContext(ctx)
	s.fail(httptest.NewRecorder(), r, nil, "unavailable", monitor.FailStore, errors.New("test: the database failed"))
	if got := failures(t, c, monitor.FailStore.String()); got != "1" {
		t.Fatalf("store failures counted: %s, want 1", got)
	}
	s.fail(httptest.NewRecorder(), r, nil, "unavailable", monitor.FailStore, context.Canceled)
	if got := failures(t, c, monitor.FailStore.String()); got != "1" {
		t.Fatalf("store failures counted after the client's own cancellation: %s, want 1", got)
	}
}
